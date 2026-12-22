// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Core OpenVMM worker lifecycle manager (safe, async Rust).
//!
//! Spawns a dedicated out-of-process `openvmm.exe --rpc` instance per VM and
//! drives all lifecycle operations asynchronously on a shared, ref-counted
//! `pal_async::DefaultPool` runtime ([`crate::runtime::SharedRuntimeLease`]):
//!
//! - Per-VM async actor task (`WorkerActor`) owns all VM state and runs
//!   TTRPC state operations (`openvmm_ttrpc_vmservice`) strictly in submission
//!   order, one at a time. Each operation has an ID, a timeout, and can be
//!   cancelled; completions and unsolicited events share one sequence counter.
//!   State queries use a separate connection so they never queue behind a
//!   long-running state operation.
//! - Async COM2 capture uses `pal_async::pipe::PolledPipe` and `PolledTimer`
//!   with zero per-VM OS threads; `openvmm.exe` stderr goes straight to an
//!   inherited log file handle.
//! - Async child exit waiting uses `pal_async::wait::PolledWait<OwnedHandle>`
//!   and `PolledTimer` with zero sleep-polling loops.
//! - Integration component status (heartbeat, KVP, shutdown) is pushed by
//!   `openvmm.exe` through the `WaitIcStatusChange` long-poll into a cache,
//!   so status getters never issue an RPC. KVP data operations run on the
//!   query connection and are not ordered with state operations.
//! - Teardown is explicit: [`OpenVmmWorker::destroy`] stops the actor, tears
//!   down the VM, and waits for every per-VM task, after which no callback
//!   can fire. The shared `DefaultPool` thread shuts down when the last lease
//!   drops.

use crate::config::GuestPowerOp;
use crate::config::KvpPool;
use crate::config::SerialPipeMode;
use crate::config::WorkerConfig;
use crate::runtime::SharedRuntimeLease;
use crate::runtime::drain_com2_pipe_async;
use crate::runtime::log_line;
use crate::win32;
use anyhow::Context as _;
use anyhow::bail;
use futures::StreamExt as _;
use futures::future::Either;
use mesh::rpc::PendingRpc;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend as _;
use mesh_rpc::Client;
use mesh_rpc::client::ClientBuilder;
use mesh_rpc::client::UnixDialier;
use openvmm_ttrpc_vmservice as vmservice;
use pal::windows::job::Job;
use pal_async::DefaultDriver;
use pal_async::task::Spawn as _;
use pal_async::task::Task;
use pal_async::timer::PolledTimer;
use pal_async::wait::PolledWait;
use parking_lot::Mutex;
use std::collections::BTreeSet;
use std::ffi::OsStr;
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
use windows_sys::Win32::Foundation::E_ABORT;
use windows_sys::Win32::Foundation::ERROR_INVALID_STATE;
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

fn resolve_com1_connect(
    mode: SerialPipeMode,
    com1_pipe_path: Option<&Path>,
) -> anyhow::Result<bool> {
    let Some(path) = com1_pipe_path else {
        return Ok(false);
    };
    match mode {
        SerialPipeMode::ServerOnly => Ok(false),
        SerialPipeMode::ClientOnly => Ok(true),
        SerialPipeMode::Auto => win32::named_pipe_exists(path)
            .with_context(|| format!("failed to probe COM1 named pipe '{}'", path.display())),
    }
}

fn generate_nonce_hex() -> anyhow::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|err| anyhow::anyhow!("CSPRNG failed generating IPC nonce: {err}"))?;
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
/// task on the adapter runtime, never from the actor itself.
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

/// Result of an accepted operation; resolves when the actor completes it.
#[must_use]
/// Failure of an accepted operation, with the HRESULT reported to the host.
#[derive(Debug, Clone)]
pub struct OpError {
    pub hr: HRESULT,
    pub message: String,
}

impl OpError {
    fn new(hr: HRESULT, err: &anyhow::Error) -> Self {
        Self {
            hr,
            message: format!("{err:#}"),
        }
    }
}

impl std::fmt::Display for OpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (0x{:08x})", self.message, self.hr as u32)
    }
}

impl std::error::Error for OpError {}

/// Marks an operation that exceeded its time budget.
#[derive(Debug)]
struct OpTimedOut(Duration);

impl std::fmt::Display for OpTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "timed out after {}s", self.0.as_secs())
    }
}

impl std::error::Error for OpTimedOut {}

/// Maps a failed operation's error to the HRESULT reported to the host.
fn op_failure_hr(err: &anyhow::Error) -> HRESULT {
    if err.downcast_ref::<OpTimedOut>().is_some() {
        win32::hr_from_win32(ERROR_TIMEOUT)
    } else {
        win32::hr_from_error(err)
    }
}

pub struct PendingOp(PendingRpc<Result<u64, OpError>>);

impl Future for PendingOp {
    type Output = Result<OpCompletion, OpError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let res = ready!(Pin::new(&mut self.get_mut().0).poll(cx));
        Poll::Ready(match res {
            Ok(Ok(sequence)) => Ok(OpCompletion { sequence }),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(OpError {
                hr: E_ABORT,
                message: "OpenVMM worker actor ended before completing the operation".to_owned(),
            }),
        })
    }
}

/// Manages a single out-of-process `openvmm.exe` worker via an async actor task
/// on the shared `pal_async::DefaultPool` runtime.
pub struct OpenVmmWorker {
    process_id: u32,
    process_handle: Option<Arc<OwnedHandle>>,
    job_handle: Option<OwnedHandle>,
    last_error: Arc<Mutex<String>>,
    // Assigning the operation ID and sending under one lock keeps IDs
    // monotonic in queue order, which lets the actor discard late cancels.
    submit: Mutex<OpSubmitter>,
    control_tx: mesh::Sender<WorkerControl>,
    query: Arc<QueryClient>,
    ic_cache: Arc<IcStatusCache>,
    actor_task: Option<Task<()>>,
    event_task: Option<Task<()>>,
    // Declared last so the tasks above are released before this lease.
    _runtime: SharedRuntimeLease,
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
    process_wait: Option<PolledWait<OwnedHandle>>,
    job_handle: Option<Job>,
    switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    dir_guard: Option<RuntimeDirGuard>,
}

impl ChildInitGuard {
    fn disarm(
        mut self,
    ) -> (
        Option<PolledWait<OwnedHandle>>,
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
            let _ = win32::terminate_process(wait.get().as_handle(), 1);
            drop(wait);
            self.job_handle.take();
            // Release kernel VMSwitch DIO ports only after terminating child/job.
            self.switch_ports.clear();
            self.dir_guard.take();
        }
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
    pub fn spawn(config: WorkerConfig) -> anyhow::Result<Self> {
        config.validate()?;
        win32::reject_reparse_point(&config.log_directory)
            .context("log_directory must not be a reparse point")?;
        std::fs::create_dir_all(&config.log_directory).with_context(|| {
            format!(
                "failed to create log directory '{}'",
                config.log_directory.display()
            )
        })?;
        // Under VMMS (`LocalSystem` + `WpToken`), lock the parent log directory
        // to `SYSTEM` + `Administrators` so standard users cannot plant symlinks
        // or tamper with log files between checks.
        if config.worker_process_token.is_some() {
            win32::set_protected_directory_dacl(&config.log_directory, None).with_context(
                || {
                    format!(
                        "failed to apply protected DACL to log directory '{}'",
                        config.log_directory.display()
                    )
                },
            )?;
        }

        let vm_sid = config
            .worker_process_token
            .as_ref()
            .map(|token| win32::get_token_user_sid_string(token.as_handle()))
            .transpose()
            .context("failed to read SID from worker_process_token")?;

        let seq = LAUNCH_SEQUENCE.fetch_add(1, Ordering::Relaxed) + 1;
        let nonce = generate_nonce_hex()?;
        let log_suffix = format!("{}-{seq}", config.vm_id);
        let adapter_log_path = config
            .log_directory
            .join(format!("adapter-{}.log", config.vm_id));
        let com2_log_path = config
            .log_directory
            .join(format!("com2-{}.log", config.vm_id));
        let com2_pipe_path = format!(r"\\.\pipe\vmms-openvmm-{nonce}-com2");

        let run_root = config.log_directory.join("run");
        win32::reject_reparse_point(&run_root).context("run root must not be a reparse point")?;
        std::fs::create_dir_all(&run_root).with_context(|| {
            format!(
                "failed to create runtime root directory '{}'",
                run_root.display()
            )
        })?;

        let runtime_dir = run_root.join(&nonce);
        let socket_path = runtime_dir.join("rpc.sock");
        let socket_path_len = socket_path
            .to_str()
            .context("socket path is not valid UTF-8")?
            .len();
        if socket_path_len > MAX_AF_UNIX_PATH_BYTES {
            bail!(
                "AF_UNIX socket path length ({socket_path_len}) exceeds Win32 SUN_LEN limit ({MAX_AF_UNIX_PATH_BYTES}); use a shorter log_directory"
            );
        }

        // Create `run\<nonce>` atomically with its protected `D:P` DACL
        // (`CreateDirectoryW` + `SECURITY_ATTRIBUTES`) so there is no TOCTOU
        // window with inherited ACLs.
        win32::create_protected_directory(&runtime_dir, vm_sid.as_deref()).with_context(|| {
            format!(
                "failed to create protected runtime directory '{}'",
                runtime_dir.display()
            )
        })?;
        let dir_guard = RuntimeDirGuard::new(runtime_dir.clone(), socket_path.clone());

        let worker_log_path = config
            .log_directory
            .join(format!("openvmm-{log_suffix}.log"));

        win32::reject_reparse_point(&adapter_log_path)?;
        win32::reject_reparse_point(&com2_log_path)?;
        win32::reject_reparse_point(&worker_log_path)?;

        log_line(
            &adapter_log_path,
            &format!(
                "CreateWorker: starting OpenVMM worker for VM {}",
                config.vm_id
            ),
        );
        log_line(
            &adapter_log_path,
            &format!("  OpenVmmPath={}", config.openvmm_path.display()),
        );
        log_line(
            &adapter_log_path,
            &format!("  FirmwarePath={}", config.firmware_path.display()),
        );
        if let Some(sid) = &vm_sid {
            log_line(&adapter_log_path, &format!("  WorkerTokenSid={sid}"));
        }
        for disk in &config.scsi_disks {
            log_line(
                &adapter_log_path,
                &format!(
                    "  ScsiDisk[{}:{}]={} (read_only={})",
                    disk.controller,
                    disk.lun,
                    disk.host_path.display(),
                    disk.read_only
                ),
            );
        }
        if let Some(com1) = &config.com1_pipe_path {
            log_line(
                &adapter_log_path,
                &format!("  Com1PipePath={}", com1.display()),
            );
        }
        log_line(
            &adapter_log_path,
            &format!(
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
        for (idx, nic) in config.nics.iter().enumerate() {
            log_line(
                &adapter_log_path,
                &format!(
                    "  Nic[{idx}]=id:{} mac:{} switch:{} port:{}",
                    nic.nic_id, nic.mac_address, nic.switch_id, nic.port_id
                ),
            );
        }
        log_line(
            &adapter_log_path,
            &format!("  SocketPath={}", socket_path.display()),
        );

        let rpc_arg = format!("path={},transport=ttrpc", socket_path.display());

        // Spawn `openvmm.exe` under `worker_process_token` (when provided) inside
        // a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object with explicit handle
        // inheritance (`NUL` stdin/stdout + stderr log file).
        let stderr_log = win32::create_worker_stderr_log(&worker_log_path).with_context(|| {
            format!(
                "failed to create worker stderr log '{}'",
                worker_log_path.display()
            )
        })?;
        let spawned = win32::spawn_worker_process(
            &config.openvmm_path,
            &[OsStr::new("--rpc"), OsStr::new(&rpc_arg)],
            &runtime_dir,
            config
                .worker_process_token
                .as_ref()
                .map(|token| token.as_handle()),
            stderr_log.as_handle(),
        )
        .with_context(|| format!("failed to launch '{}'", config.openvmm_path.display()))?;
        drop(stderr_log);

        let process_id = spawned.process_id;
        let process_handle = win32::duplicate_handle_owned(spawned.process_handle.as_handle())
            .context("DuplicateHandle failed for newly spawned worker process")?;
        log_line(
            &adapter_log_path,
            &format!("Launched openvmm.exe PID={process_id}"),
        );

        let runtime = SharedRuntimeLease::acquire();
        let driver = runtime.driver();
        let process_wait = PolledWait::new(&driver, spawned.process_handle)
            .context("failed to register async process wait for openvmm.exe")?;

        let mut init_guard = ChildInitGuard {
            process_wait: Some(process_wait),
            job_handle: Some(spawned.job_handle),
            switch_ports: Vec::with_capacity(config.nics.len()),
            dir_guard: Some(dir_guard),
        };

        // Create and hold the kernel VMSwitch DIO switch ports in the host
        // (`vmms.exe`, LocalSystem) process before `CreateVM` so the sandboxed
        // `openvmm.exe` worker can connect its `DioNic` to them. The guard
        // and later the actor release them only after `openvmm.exe` exits.
        for (idx, nic) in config.nics.iter().enumerate() {
            let port = vmswitch::kernel::SwitchPort::new(&vmswitch::kernel::SwitchPortId {
                switch: nic.switch_id,
                port: nic.port_id,
            })
            .with_context(|| {
                format!(
                    "failed to create VMSwitch DIO port switch={} port={} for nic[{idx}]",
                    nic.switch_id, nic.port_id
                )
            })?;
            log_line(
                &adapter_log_path,
                &format!(
                    "  Created VMSwitch DIO port for nic[{idx}]: switch={} port={}",
                    nic.switch_id, nic.port_id
                ),
            );
            init_guard.switch_ports.push(port);
        }

        let com1_connect =
            resolve_com1_connect(config.com1_pipe_mode, config.com1_pipe_path.as_deref())?;
        if config.com1_pipe_path.is_some() {
            log_line(
                &adapter_log_path,
                &format!(
                    "  Com1PipeMode={:?} -> {}",
                    config.com1_pipe_mode,
                    if com1_connect { "client" } else { "server" }
                ),
            );
        }
        let com1_sddl = if !com1_connect {
            config
                .com1_pipe_path
                .as_ref()
                .map(|_| win32::build_com1_pipe_sddl(vm_sid.as_deref()))
                .transpose()
                .context("failed to build COM1 pipe SDDL")?
        } else {
            None
        };
        let com2_sddl = win32::build_com2_pipe_sddl(vm_sid.as_deref())
            .context("failed to build COM2 pipe SDDL")?;
        let create_req = if let Some(restore_dir) = &config.restore_from_dir {
            win32::reject_reparse_point(restore_dir)
                .context("restoreDirectory must not be a reparse point")?;
            log_line(
                &adapter_log_path,
                &format!("  RestoreDirectory={}", restore_dir.display()),
            );
            CreateRequest::Restore(config.to_restore_vm_request(
                restore_dir,
                &com2_pipe_path,
                Some(&com2_sddl),
                com1_connect,
                com1_sddl.as_deref(),
            )?)
        } else {
            CreateRequest::Create(config.to_create_vm_request(
                &com2_pipe_path,
                Some(&com2_sddl),
                com1_connect,
                com1_sddl.as_deref(),
                Some(&runtime_dir.join(RAM_BACKING_FILE)),
            )?)
        };

        let (process_wait, job_handle, switch_ports, runtime_dir, socket_path) =
            init_guard.disarm();
        let client = build_rpc_client(&driver, &socket_path);
        Ok(Self::start_actor(
            process_id,
            Some(process_handle),
            runtime,
            ActorInit {
                client,
                process_wait,
                job: job_handle,
                switch_ports,
                create_req: Some(create_req),
                com2: Some(Com2Capture {
                    pipe_path: com2_pipe_path,
                    log_path: com2_log_path,
                }),
                adapter_log_path,
                socket_path,
                runtime_dir: Some(runtime_dir),
                vm_sid,
                watch_guest_reset: !config.stop_on_reset,
            },
            config.on_event,
            &log_suffix,
        ))
    }

    fn start_actor(
        process_id: u32,
        process_handle: Option<OwnedHandle>,
        runtime: SharedRuntimeLease,
        init: ActorInit,
        on_event: Option<WorkerEventCallback>,
        name_suffix: &str,
    ) -> Self {
        let driver = runtime.driver();
        let last_error = Arc::new(Mutex::new(String::new()));
        let vm_created = init.create_req.is_none();
        let vm_alive = Arc::new(AtomicBool::new(vm_created));
        let ic_cache = Arc::new(IcStatusCache::default());
        let query = Arc::new(QueryClient {
            client: build_rpc_client(&driver, &init.socket_path),
            vm_alive: Arc::clone(&vm_alive),
            last_error: Arc::clone(&last_error),
            adapter_log_path: init.adapter_log_path.clone(),
        });
        let (req_tx, req_rx) = mesh::channel();
        let (control_tx, control_rx) = mesh::channel();
        let (event_tx, event_task) = match on_event {
            Some(cb) => {
                let (tx, mut rx) = mesh::channel::<WorkerEvent>();
                let task = driver.spawn(format!("openvmm-events-{name_suffix}"), async move {
                    while let Some(event) = rx.next().await {
                        cb(event);
                    }
                });
                (Some(tx), Some(task))
            }
            None => (None, None),
        };
        // Duplicated so the host can hold the job (and so keep the worker
        // contained) independently of the adapter.
        let job_handle = init
            .job
            .as_ref()
            .and_then(|job| win32::duplicate_handle_owned(job.as_handle()).ok());
        let actor = WorkerActor {
            driver: driver.clone(),
            client: Arc::new(init.client),
            process_wait: init.process_wait,
            process_exited: false,
            job: init.job,
            switch_ports: init.switch_ports,
            create_req: init.create_req,
            vm_created,
            needs_teardown: vm_created,
            vm_alive,
            vm_sid: init.vm_sid,
            com2: init.com2,
            com2_task: None,
            wait_vm: None,
            halted: false,
            halt_waiters: Vec::new(),
            expected_stop: false,
            watch_guest_reset: init.watch_guest_reset,
            guest_reset: None,
            guest_resets_seen: 0,
            ic_status: None,
            ic_generation: 0,
            ic_cache: Arc::clone(&ic_cache),
            save_torn_down: None,
            in_flight: None,
            cancelled: BTreeSet::new(),
            last_dequeued: 0,
            next_sequence: 1,
            event_tx,
            last_error: Arc::clone(&last_error),
            adapter_log_path: init.adapter_log_path,
            socket_path: init.socket_path,
            runtime_dir: init.runtime_dir,
            req_rx,
            control_rx,
            control_open: true,
            name_suffix: name_suffix.to_owned(),
            _runtime: SharedRuntimeLease::acquire(),
        };
        let actor_task = driver.spawn(format!("openvmm-worker-{name_suffix}"), actor.run());
        Self {
            process_id,
            process_handle: process_handle.map(Arc::new),
            job_handle,
            last_error,
            submit: Mutex::new(OpSubmitter {
                last_op_id: 0,
                tx: req_tx,
            }),
            control_tx,
            query,
            ic_cache,
            actor_task: Some(actor_task),
            event_task,
            _runtime: runtime,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_test_connection(
        process_id: u32,
        client: Client,
        runtime: SharedRuntimeLease,
        socket_path: PathBuf,
        adapter_log_path: PathBuf,
        on_event: Option<WorkerEventCallback>,
    ) -> Self {
        Self::start_actor(
            process_id,
            None,
            runtime,
            ActorInit {
                client,
                process_wait: None,
                job: None,
                switch_ports: Vec::new(),
                create_req: None,
                com2: None,
                adapter_log_path,
                socket_path,
                runtime_dir: None,
                vm_sid: None,
                watch_guest_reset: true,
            },
            on_event,
            "test",
        )
    }

    #[cfg(test)]
    pub(crate) fn set_last_error_for_test(&self, msg: &str) {
        *self.last_error.lock() = msg.to_owned();
    }

    /// Returns the OS process identifier of the child `openvmm.exe` worker.
    pub fn process_id(&self) -> u32 {
        self.process_id
    }

    /// Duplicates the child `openvmm.exe` process handle into the current
    /// process without involving the actor.
    pub fn duplicate_process_handle(&self) -> anyhow::Result<HANDLE> {
        let res = self
            .process_handle
            .as_ref()
            .context("worker process handle is no longer available")
            .and_then(|handle| {
                win32::duplicate_handle_raw(handle.as_handle())
                    .context("DuplicateHandle failed for worker process")
            });
        if let Err(err) = &res {
            *self.last_error.lock() = format!("{err:#}");
        }
        res
    }

    /// Duplicates the worker's job object handle into the current process.
    pub fn duplicate_job_handle(&self) -> anyhow::Result<HANDLE> {
        let res = self
            .job_handle
            .as_ref()
            .context("worker job handle is not available")
            .and_then(|handle| {
                win32::duplicate_handle_raw(handle.as_handle())
                    .context("DuplicateHandle failed for worker job")
            });
        if let Err(err) = &res {
            *self.last_error.lock() = format!("{err:#}");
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
        let pending = submit.tx.call(WorkerRpc::Op, (op_id, op));
        (op_id, PendingOp(pending))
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
    pub fn query_state(&self) -> impl Future<Output = anyhow::Result<VmState>> + Send + 'static {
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
    pub fn ic_status(&self) -> anyhow::Result<IcStatus> {
        let res = self
            .ic_cache
            .get()
            .context("integration component status rejected: VM is not running");
        self.query.record_error(res)
    }

    /// Reads the guest KVP entry at `(pool, index)`; `None` past the last
    /// entry.
    pub fn kvp_enumerate(
        &self,
        pool: KvpPool,
        index: u32,
    ) -> impl Future<Output = anyhow::Result<Option<(String, String)>>> + Send + 'static {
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
    ) -> impl Future<Output = anyhow::Result<()>> + Send + 'static {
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
    ) -> impl Future<Output = anyhow::Result<()>> + Send + 'static {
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
    ) -> impl Future<Output = anyhow::Result<FormattedKvpIpInfo>> + Send + 'static {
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
    ) -> impl Future<Output = anyhow::Result<()>> + Send + 'static {
        let query = Arc::clone(&self.query);
        async move {
            let res = query.handle_kvp_set_ip_info(adapter_id, info).await;
            query.record_error(res)
        }
    }

    /// Returns a copy of the most recent error message recorded on this worker.
    pub fn last_error(&self) -> String {
        self.last_error.lock().clone()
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
    process_wait: Option<PolledWait<OwnedHandle>>,
    job: Option<Job>,
    switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    /// `None` when the VM already exists (test connections).
    create_req: Option<CreateRequest>,
    com2: Option<Com2Capture>,
    adapter_log_path: PathBuf,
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

type OpFuture = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>;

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
    OpDone(anyhow::Result<()>),
    Request(Option<WorkerRpc>),
}

/// Per-VM actor. Runs at most one state operation at a time, in submission
/// order, while it keeps handling cancellation, guest halt, and process exit.
struct WorkerActor {
    driver: DefaultDriver,
    client: Arc<Client>,
    process_wait: Option<PolledWait<OwnedHandle>>,
    process_exited: bool,
    job: Option<Job>,
    switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    create_req: Option<CreateRequest>,
    vm_created: bool,
    /// Whether `TeardownVM` is needed during cleanup. Set once creation has
    /// been attempted, since a failed or aborted `CreateVM` may have taken
    /// effect remotely.
    needs_teardown: bool,
    /// Mirrors `vm_created` for [`QueryClient`].
    vm_alive: Arc<AtomicBool>,
    vm_sid: Option<String>,
    com2: Option<Com2Capture>,
    com2_task: Option<Task<()>>,
    /// Outstanding `WaitVM` call; resolves when the guest halts.
    wait_vm: Option<mesh_rpc::client::Call<()>>,
    halted: bool,
    halt_waiters: Vec<mesh::OneshotSender<()>>,
    /// A host-requested stop is in progress or done, so a guest halt is not
    /// reported as an event.
    expected_stop: bool,
    watch_guest_reset: bool,
    /// Outstanding `WaitGuestReset` long-poll.
    guest_reset: Option<mesh_rpc::client::Call<vmservice::WaitGuestResetResponse>>,
    guest_resets_seen: u64,
    /// Outstanding `WaitIcStatusChange` long-poll feeding `ic_cache`.
    ic_status: Option<mesh_rpc::client::Call<vmservice::WaitIcStatusChangeResponse>>,
    ic_generation: u64,
    ic_cache: Arc<IcStatusCache>,
    /// Set by an in-flight `Save` once it has torn down the VM, so the actor
    /// knows the VM is gone even if committing the snapshot then fails.
    save_torn_down: Option<Arc<AtomicBool>>,
    in_flight: Option<InFlight>,
    /// Cancel requests for operations that are still queued.
    cancelled: BTreeSet<OpId>,
    last_dequeued: OpId,
    next_sequence: u64,
    event_tx: Option<mesh::Sender<WorkerEvent>>,
    last_error: Arc<Mutex<String>>,
    adapter_log_path: PathBuf,
    socket_path: PathBuf,
    runtime_dir: Option<PathBuf>,
    req_rx: mesh::Receiver<WorkerRpc>,
    control_rx: mesh::Receiver<WorkerControl>,
    control_open: bool,
    name_suffix: String,
    // Keeps the shared runtime referenced until the actor has fully cleaned up.
    _runtime: SharedRuntimeLease,
}

impl WorkerActor {
    async fn run(mut self) {
        if self.vm_created {
            self.on_vm_created();
        }
        let destroy = loop {
            match std::future::poll_fn(|cx| self.poll_wake(cx)).await {
                Wake::Control(Some(WorkerControl::Cancel(op_id))) => self.cancel(op_id),
                Wake::Control(Some(WorkerControl::Destroy(rpc))) => break Some(rpc),
                Wake::Control(None) => self.control_open = false,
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

        self.log("Destroy: tearing down worker");
        self.abort_in_flight(E_ABORT, "worker is being destroyed");
        while let Ok(WorkerRpc::Op(rpc)) = self.req_rx.try_recv() {
            let ((op_id, op), rpc) = rpc.split();
            let err = anyhow::anyhow!(
                "operation {op_id} ({}) aborted: worker is being destroyed",
                op.name()
            );
            rpc.complete(Err(OpError::new(E_ABORT, &err)));
        }
        self.event_tx = None;
        self.cleanup().await;
        if let Some(rpc) = destroy {
            rpc.complete(());
        }
    }

    fn poll_wake(&mut self, cx: &mut Context<'_>) -> Poll<Wake> {
        if self.control_open {
            if let Poll::Ready(msg) = self.control_rx.poll_next_unpin(cx) {
                return Poll::Ready(Wake::Control(msg));
            }
        }
        if !self.process_exited {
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

    fn log(&self, line: &str) {
        log_line(&self.adapter_log_path, line);
    }

    fn next_sequence(&mut self) -> u64 {
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        sequence
    }

    fn emit(&mut self, kind: WorkerEventKind) {
        let sequence = self.next_sequence();
        self.log(&format!("Event #{sequence}: {kind:?}"));
        if let Some(tx) = &self.event_tx {
            tx.send(WorkerEvent { sequence, kind });
        }
    }

    fn record_error(&self, err: &anyhow::Error) {
        let msg = format!("{err:#}");
        self.log(&format!("Error: {msg}"));
        *self.last_error.lock() = msg;
    }

    fn begin_op(&mut self, rpc: Rpc<(OpId, WorkerOp), Result<u64, OpError>>) {
        let ((op_id, op), rpc) = rpc.split();
        self.last_dequeued = op_id;
        let was_cancelled = self.cancelled.remove(&op_id);
        // IDs arrive in increasing order, so older entries can never match.
        self.cancelled = self.cancelled.split_off(&op_id);
        if was_cancelled {
            let err = anyhow::anyhow!("operation {op_id} ({}) was cancelled", op.name());
            self.record_error(&err);
            rpc.complete(Err(OpError::new(E_ABORT, &err)));
            return;
        }
        self.log(&format!("Op {op_id}: {} begin", op.name()));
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
            Err(err) => {
                let hr = if self.process_exited {
                    win32::hr_from_win32(ERROR_PROCESS_ABORTED)
                } else {
                    win32::hr_from_win32(ERROR_INVALID_STATE)
                };
                self.record_error(&err);
                rpc.complete(Err(OpError::new(hr, &err)));
            }
        }
    }

    fn reject_unless_created(&self, op: &WorkerOp) -> anyhow::Result<()> {
        if self.process_exited {
            bail!(
                "{} rejected: openvmm.exe worker process has exited",
                op.name()
            );
        }
        if !self.vm_created {
            if self.create_req.is_some() {
                bail!("{} rejected: VM has not been initialized", op.name());
            }
            bail!("{} rejected: VM has already been torn down", op.name());
        }
        Ok(())
    }

    fn build_op(&mut self, op: &WorkerOp) -> anyhow::Result<OpFuture> {
        let client = Arc::clone(&self.client);
        let log_path = self.adapter_log_path.clone();
        Ok(match op {
            WorkerOp::Initialize => {
                if self.process_exited {
                    bail!("Initialize rejected: openvmm.exe worker process has exited");
                }
                let req = self
                    .create_req
                    .take()
                    .context("Initialize rejected: VM is already initialized")?;
                self.needs_teardown = true;
                Box::pin(initialize_vm(client, req, log_path))
            }
            WorkerOp::Start | WorkerOp::Resume => {
                self.reject_unless_created(op)?;
                Box::pin(call_empty(client, vmservice::Vm::ResumeVm, "ResumeVM"))
            }
            WorkerOp::Pause => {
                self.reject_unless_created(op)?;
                Box::pin(call_empty(client, vmservice::Vm::PauseVm, "PauseVM"))
            }
            WorkerOp::Reset => {
                self.reject_unless_created(op)?;
                Box::pin(call_empty(client, vmservice::Vm::ResetVm, "ResetVM"))
            }
            &WorkerOp::GuestShutdown { operation, force } => {
                self.reject_unless_created(op)?;
                Box::pin(guest_shutdown(client, operation, force))
            }
            WorkerOp::Shutdown { force: false } => {
                self.reject_unless_created(op)?;
                let halted = self.register_halt_waiter()?;
                self.expected_stop = true;
                Box::pin(graceful_shutdown(
                    client,
                    self.driver.clone(),
                    halted,
                    log_path,
                ))
            }
            WorkerOp::Shutdown { force: true } | WorkerOp::PowerOff => {
                self.expected_stop = true;
                if !self.needs_teardown || self.process_exited {
                    // Already torn down (or nothing left to tear down):
                    // stopping is idempotent.
                    Box::pin(async { Ok(()) })
                } else {
                    Box::pin(async move {
                        teardown_vm(&client, &log_path).await;
                        Ok(())
                    })
                }
            }
            WorkerOp::Save { destination_dir } => {
                self.reject_unless_created(op)?;
                // Saving tears the VM down, so the resulting halt is expected.
                self.expected_stop = true;
                let torn_down = Arc::new(AtomicBool::new(false));
                self.save_torn_down = Some(Arc::clone(&torn_down));
                Box::pin(save_vm(
                    client,
                    destination_dir.clone(),
                    self.vm_sid.clone(),
                    log_path,
                    torn_down,
                ))
            }
        })
    }

    fn register_halt_waiter(&mut self) -> anyhow::Result<mesh::OneshotReceiver<()>> {
        let (tx, rx) = mesh::oneshot();
        if self.halted {
            tx.send(());
        } else if self.wait_vm.is_some() {
            self.halt_waiters.push(tx);
        } else {
            bail!("Shutdown rejected: guest halt watcher is not running");
        }
        Ok(rx)
    }

    fn finish_op(&mut self, res: anyhow::Result<()>) {
        let InFlight { op_id, op, rpc, .. } = self.in_flight.take().expect("op in flight");
        match res {
            Ok(()) => {
                match op {
                    WorkerOp::Initialize => {
                        self.vm_created = true;
                        self.on_vm_created();
                    }
                    WorkerOp::Shutdown { .. } | WorkerOp::PowerOff | WorkerOp::Save { .. } => {
                        self.save_torn_down = None;
                        self.on_vm_torn_down();
                    }
                    _ => {}
                }
                self.last_error.lock().clear();
                let sequence = self.next_sequence();
                self.log(&format!(
                    "Op {op_id}: {} completed (#{sequence})",
                    op.name()
                ));
                rpc.complete(Ok(sequence));
            }
            Err(err) => {
                self.on_op_failed(&op);
                let hr = op_failure_hr(&err);
                let err = err.context(format!("operation {op_id} ({}) failed", op.name()));
                self.record_error(&err);
                rpc.complete(Err(OpError::new(hr, &err)));
            }
        }
    }

    fn on_op_failed(&mut self, op: &WorkerOp) {
        match op {
            WorkerOp::Shutdown { force: false } => {
                // The VM is still running; a later halt is guest-initiated
                // again.
                self.expected_stop = false;
            }
            WorkerOp::Save { .. } => {
                let torn_down = self
                    .save_torn_down
                    .take()
                    .is_some_and(|flag| flag.load(Ordering::Acquire));
                if torn_down {
                    // Committing the snapshot failed after teardown; the VM is
                    // gone regardless.
                    self.on_vm_torn_down();
                } else {
                    self.expected_stop = false;
                }
            }
            _ => {}
        }
    }

    fn cancel(&mut self, op_id: OpId) {
        if self.in_flight.as_ref().is_some_and(|f| f.op_id == op_id) {
            self.abort_in_flight(E_ABORT, "cancelled");
        } else if op_id > self.last_dequeued {
            self.cancelled.insert(op_id);
        }
    }

    fn abort_in_flight(&mut self, hr: HRESULT, reason: &str) {
        if let Some(InFlight {
            op_id,
            op,
            rpc,
            fut,
        }) = self.in_flight.take()
        {
            drop(fut);
            self.on_op_failed(&op);
            let err = anyhow::anyhow!("operation {op_id} ({}) aborted: {reason}", op.name());
            self.record_error(&err);
            rpc.complete(Err(OpError::new(hr, &err)));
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
            self.com2_task = Some(self.driver.spawn(
                format!("openvmm-com2-{}", self.name_suffix),
                drain_com2_pipe_async(self.driver.clone(), com2.pipe_path, com2.log_path),
            ));
        }
    }

    /// Marks the VM as gone and drops everything that only makes sense while
    /// it exists.
    fn on_vm_torn_down(&mut self) {
        self.vm_created = false;
        self.needs_teardown = false;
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
                    self.log(&format!("Guest reset (count={})", resp.reset_count));
                    self.emit(WorkerEventKind::GuestReset);
                }
                if self.vm_created {
                    self.arm_guest_reset();
                }
            }
            Err(status) => {
                if self.vm_created && !self.process_exited {
                    self.log(&format!("WaitGuestReset terminated: {status:?}"));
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
                if self.vm_created {
                    self.arm_ic_status();
                }
            }
            Err(status) => {
                // Without the long-poll the cache would go stale, so stop
                // serving it rather than report old values.
                self.ic_cache.close();
                if self.vm_created && !self.process_exited {
                    self.log(&format!("WaitIcStatusChange terminated: {status:?}"));
                }
            }
        }
    }

    fn on_wait_vm(&mut self, res: Result<(), mesh_rpc::service::Status>) {
        match res {
            Ok(()) => {
                self.halted = true;
                for waiter in self.halt_waiters.drain(..) {
                    waiter.send(());
                }
                let stopping =
                    self.expected_stop || self.in_flight.as_ref().is_some_and(|f| f.op.stops_vm());
                if stopping {
                    self.log("Guest halted during host-requested stop");
                } else {
                    self.log("Guest halted (WaitVM completed)");
                    self.emit(WorkerEventKind::GuestHalted);
                }
            }
            Err(status) => {
                // Dropping the waiters fails any graceful shutdown waiting on
                // the halt.
                self.halt_waiters.clear();
                if self.vm_created && !self.process_exited {
                    self.log(&format!("WaitVM terminated unexpectedly: {status:?}"));
                }
            }
        }
    }

    fn on_process_exited(&mut self) {
        self.process_exited = true;
        let exit_code = self
            .process_wait
            .as_ref()
            .and_then(|w| win32::try_get_exit_code(w.get().as_handle()).ok().flatten());
        let code = exit_code.map_or_else(|| "unknown".to_owned(), |c| format!("0x{c:x} ({c})"));
        self.log(&format!("openvmm.exe exited (exit code: {code})"));
        self.vm_created = false;
        self.needs_teardown = false;
        self.vm_alive.store(false, Ordering::Release);
        self.ic_cache.close();
        self.wait_vm = None;
        self.guest_reset = None;
        self.ic_status = None;
        self.halt_waiters.clear();
        self.abort_in_flight(
            win32::hr_from_win32(ERROR_PROCESS_ABORTED),
            &format!("openvmm.exe exited (exit code: {code})"),
        );
        self.emit(WorkerEventKind::WorkerExited { exit_code });
    }

    async fn cleanup(mut self) {
        self.wait_vm = None;
        self.guest_reset = None;
        self.ic_status = None;
        self.vm_alive.store(false, Ordering::Release);
        self.ic_cache.close();
        let child_alive = !self.process_exited
            && self
                .process_wait
                .as_ref()
                .is_none_or(|w| matches!(win32::try_get_exit_code(w.get().as_handle()), Ok(None)));
        if child_alive {
            if self.needs_teardown {
                let _ = self
                    .client
                    .call()
                    .timeout(Some(WORKER_EXIT_WAIT))
                    .start(vmservice::Vm::TeardownVm, ())
                    .await;
                self.needs_teardown = false;
                self.vm_created = false;
            }
            let _ = self
                .client
                .call()
                .timeout(Some(Duration::from_secs(2)))
                .start(vmservice::Vm::Quit, ())
                .await;
        }
        // Every operation future (the only other owner) has been dropped.
        if let Ok(client) = Arc::try_unwrap(self.client) {
            client.shutdown().await;
        }

        if let Some(wait) = self.process_wait.take() {
            if child_alive {
                wait_or_kill_process_async(
                    &self.driver,
                    wait,
                    WORKER_EXIT_WAIT,
                    &self.adapter_log_path,
                )
                .await;
            }
        }
        self.job.take();
        // Release kernel switch ports only after `openvmm.exe` has exited.
        self.switch_ports.clear();

        if let Some(com2_task) = self.com2_task.take() {
            com2_task.cancel().await;
        }

        let _ = std::fs::remove_file(&self.socket_path);
        if let Some(runtime_dir) = self.runtime_dir.take() {
            let _ = std::fs::remove_file(runtime_dir.join(RAM_BACKING_FILE));
            let _ = std::fs::remove_dir(&runtime_dir);
        }
        log_line(&self.adapter_log_path, "Destroy: worker torn down");
    }
}

fn with_op_timeout(driver: &DefaultDriver, timeout: Duration, fut: OpFuture) -> OpFuture {
    let mut timer = PolledTimer::new(driver);
    Box::pin(async move {
        let fut = std::pin::pin!(fut);
        let sleep = std::pin::pin!(timer.sleep(timeout));
        match futures::future::select(fut, sleep).await {
            Either::Left((res, _)) => res,
            Either::Right(_) => Err(OpTimedOut(timeout).into()),
        }
    })
}

async fn call_empty<F>(client: Arc<Client>, rpc_fn: F, name: &'static str) -> anyhow::Result<()>
where
    F: FnOnce((), mesh::OneshotSender<Result<(), mesh_rpc::service::Status>>) -> vmservice::Vm,
{
    client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(rpc_fn, ())
        .await
        .map_err(|status| anyhow::anyhow!("{name} failed: {status:?}"))
}

async fn initialize_vm(
    client: Arc<Client>,
    create_req: CreateRequest,
    log_path: PathBuf,
) -> anyhow::Result<()> {
    let caps = client
        .call()
        .timeout(Some(RPC_CONNECT_TIMEOUT))
        .wait_ready(true)
        .start(vmservice::Vm::CapabilitiesVm, ())
        .await
        .map_err(|status| anyhow::anyhow!("CapabilitiesVM failed: {status:?}"))?;
    log_line(
        &log_path,
        &format!(
            "CapabilitiesVM succeeded, supported_guest_os={:?}",
            caps.supported_guest_os
        ),
    );
    match create_req {
        CreateRequest::Create(req) => {
            client
                .call()
                .timeout(Some(RPC_CALL_TIMEOUT))
                .start(vmservice::Vm::CreateVm, req)
                .await
                .map_err(|status| anyhow::anyhow!("CreateVM failed: {status:?}"))?;
            log_line(
                &log_path,
                "CreateVM succeeded; VM is initialized and ready for Start",
            );
        }
        CreateRequest::Restore(req) => {
            let resp = client
                .call()
                .timeout(Some(RPC_CALL_TIMEOUT))
                .start(vmservice::Vm::RestoreVm, req)
                .await
                .map_err(|status| anyhow::anyhow!("RestoreVM failed: {status:?}"))?;
            log_line(
                &log_path,
                &format!(
                    "RestoreVM succeeded (snapshot_id={}); VM is paused and ready for Start",
                    resp.snapshot_id
                ),
            );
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
    log_path: PathBuf,
    torn_down: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    win32::reject_reparse_point(&destination_dir)
        .context("save destination must not be a reparse point")?;
    let parent = destination_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("save destination must have a parent directory")?;
    win32::reject_reparse_point(parent)
        .context("save destination parent must not be a reparse point")?;
    std::fs::create_dir_all(parent).with_context(|| {
        format!(
            "failed to create save parent directory '{}'",
            parent.display()
        )
    })?;

    let nonce = generate_nonce_hex()?;
    let staging_parent = parent.join(format!(".save-staging-{nonce}"));
    win32::create_protected_directory(&staging_parent, vm_sid.as_deref()).with_context(|| {
        format!(
            "failed to create protected save staging directory '{}'",
            staging_parent.display()
        )
    })?;

    let staging_snap = staging_parent.join("snap");
    let res = async {
        let staging_snap_str = staging_snap
            .to_str()
            .context("save staging path is not valid UTF-8")?
            .to_owned();
        log_line(
            &log_path,
            &format!(
                "Save -> SaveVM(staging='{}', final='{}')",
                staging_snap.display(),
                destination_dir.display()
            ),
        );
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
            .map_err(|status| anyhow::anyhow!("SaveVM failed: {status:?}"))?;
        log_line(
            &log_path,
            &format!(
                "SaveVM succeeded (snapshot_id={}); tearing down VM and committing snapshot",
                resp.snapshot_id
            ),
        );

        teardown_vm(&client, &log_path).await;
        torn_down.store(true, Ordering::Release);

        if destination_dir.exists() {
            std::fs::remove_dir_all(&destination_dir).with_context(|| {
                format!(
                    "failed to remove prior snapshot directory '{}'",
                    destination_dir.display()
                )
            })?;
        }
        std::fs::rename(&staging_snap, &destination_dir).with_context(|| {
            format!(
                "failed to move snapshot '{}' into '{}'",
                staging_snap.display(),
                destination_dir.display()
            )
        })?;
        anyhow::Ok(())
    }
    .await;

    if res.is_ok() {
        let _ = std::fs::remove_dir(&staging_parent);
        log_line(
            &log_path,
            &format!("Save committed cleanly to '{}'", destination_dir.display()),
        );
    } else {
        let _ = std::fs::remove_dir_all(&staging_parent);
    }
    res
}

async fn guest_shutdown(
    client: Arc<Client>,
    operation: GuestPowerOp,
    force: bool,
) -> anyhow::Result<()> {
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
        .map_err(|status| {
            anyhow::anyhow!("Hyper-V IC ShutdownVM({operation:?}) failed: {status:?}")
        })
}

async fn graceful_shutdown(
    client: Arc<Client>,
    driver: DefaultDriver,
    halted: mesh::OneshotReceiver<()>,
    log_path: PathBuf,
) -> anyhow::Result<()> {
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
        .map_err(|status| anyhow::anyhow!("ACPI ShutdownVM failed: {status:?}"))?;

    let mut timer = PolledTimer::new(&driver);
    let halted = std::pin::pin!(halted);
    let sleep = std::pin::pin!(timer.sleep(SHUTDOWN_WAIT_TIMEOUT));
    match futures::future::select(halted, sleep).await {
        Either::Left((Ok(()), _)) => {}
        Either::Left((Err(_), _)) => {
            bail!("guest halt watcher ended during ACPI shutdown")
        }
        Either::Right(_) => bail!("guest did not halt within ACPI shutdown timeout"),
    }
    teardown_vm(&client, &log_path).await;
    Ok(())
}

/// Tears down the VM. A failure is logged and otherwise ignored so stopping
/// stays idempotent.
async fn teardown_vm(client: &Client, log_path: &Path) {
    log_line(log_path, "TeardownVM");
    let res = client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(vmservice::Vm::TeardownVm, ())
        .await;
    if let Err(status) = res {
        log_line(
            log_path,
            &format!("Warning: TeardownVM returned {status:?}; proceeding with shutdown"),
        );
    }
}

/// Connection used for queries (VM state, KVP) that must not queue behind
/// long-running state operations on the worker actor, matching vmwp, which
/// serves these on threads separate from its ordered state dispatcher.
struct QueryClient {
    client: Client,
    vm_alive: Arc<AtomicBool>,
    last_error: Arc<Mutex<String>>,
    adapter_log_path: PathBuf,
}

impl QueryClient {
    fn ensure_vm_created(&self, op_name: &str) -> anyhow::Result<()> {
        if !self.vm_alive.load(Ordering::Acquire) {
            bail!("{op_name} rejected: VM is not running");
        }
        Ok(())
    }

    /// Records failures only. Unlike the actor, a successful query never
    /// clears the last error, so a concurrent query cannot erase the error of
    /// a failed state operation before the host reads it.
    fn record_error<T>(&self, res: anyhow::Result<T>) -> anyhow::Result<T> {
        if let Err(err) = &res {
            let msg = format!("{err:#}");
            log_line(&self.adapter_log_path, &format!("Error: {msg}"));
            *self.last_error.lock() = msg;
        }
        res
    }

    async fn handle_query_state(&self, process: Option<&OwnedHandle>) -> anyhow::Result<VmState> {
        if let Some(process) = process {
            if win32::try_get_exit_code(process.as_handle())?.is_some() {
                bail!("openvmm.exe worker process has exited");
            }
        }
        let props = self
            .client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(
                vmservice::Vm::PropertiesVm,
                vmservice::PropertiesVmRequest { types: Vec::new() },
            )
            .await
            .map_err(|status| anyhow::anyhow!("PropertiesVM failed: {status:?}"))?;
        let proto_state =
            vmservice::VmState::from_i32(props.state).unwrap_or(vmservice::VmState::Uninitialized);
        Ok(VmState::from(proto_state))
    }

    async fn handle_kvp_enumerate(
        &self,
        pool: KvpPool,
        index: u32,
    ) -> anyhow::Result<Option<(String, String)>> {
        self.ensure_vm_created("EnumerateKvp")?;
        let resp = self
            .client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(
                vmservice::Vm::EnumerateKvp,
                vmservice::EnumerateKvpRequest {
                    pool: vmservice::KvpPool::from(pool) as i32,
                    index,
                },
            )
            .await
            .map_err(|status| anyhow::anyhow!("EnumerateKvp failed: {status:?}"))?;
        if !resp.found {
            return Ok(None);
        }
        let item = resp
            .item
            .context("EnumerateKvp returned found=true without item")?;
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
    ) -> anyhow::Result<()> {
        self.ensure_vm_created("SetKvp")?;
        self.client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(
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
            .map_err(|status| anyhow::anyhow!("SetKvp failed: {status:?}"))
    }

    async fn handle_kvp_delete(&self, pool: KvpPool, key: String) -> anyhow::Result<()> {
        self.ensure_vm_created("DeleteKvp")?;
        self.client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(
                vmservice::Vm::DeleteKvp,
                vmservice::DeleteKvpRequest {
                    pool: vmservice::KvpPool::from(pool) as i32,
                    key,
                },
            )
            .await
            .map_err(|status| anyhow::anyhow!("DeleteKvp failed: {status:?}"))
    }

    async fn handle_kvp_get_ip_info(
        &self,
        mac_address: String,
    ) -> anyhow::Result<FormattedKvpIpInfo> {
        self.ensure_vm_created("GetKvpIpInfo")?;
        let resp = self
            .client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(
                vmservice::Vm::GetKvpIpInfo,
                vmservice::GetKvpIpInfoRequest {
                    adapter_id: mac_address,
                },
            )
            .await
            .map_err(|status| anyhow::anyhow!("GetKvpIpInfo failed: {status:?}"))?;
        let info = resp
            .info
            .context("GetKvpIpInfo returned empty info payload")?;
        Ok(format_kvp_ip_info(info))
    }

    async fn handle_kvp_set_ip_info(
        &self,
        adapter_id: String,
        info: FormattedKvpIpInfo,
    ) -> anyhow::Result<()> {
        self.ensure_vm_created("SetKvpIpInfo")?;
        let proto_info = parse_formatted_kvp_ip_info(&info)?;
        self.client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(
                vmservice::Vm::SetKvpIpInfo,
                vmservice::SetKvpIpInfoRequest {
                    adapter_id,
                    info: Some(proto_info),
                },
            )
            .await
            .map_err(|status| anyhow::anyhow!("SetKvpIpInfo failed: {status:?}"))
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

fn parse_formatted_kvp_ip_info(info: &FormattedKvpIpInfo) -> anyhow::Result<vmservice::KvpIpInfo> {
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
            let prefix_length: u32 = sub_str
                .trim_start_matches('/')
                .parse()
                .with_context(|| format!("invalid IPv6 prefix '{sub_str}'"))?;
            ipv6_addresses.push(vmservice::KvpIpv6AddressInfo {
                address: v6.to_string(),
                prefix_length,
                origin: vmservice::KvpAddressOrigin::Unknown as i32,
            });
        } else {
            bail!("invalid IP address '{ip_str}'");
        }
    }

    let split_v4_v6 = |list: &str| -> anyhow::Result<(Vec<String>, Vec<String>)> {
        let mut v4s = Vec::new();
        let mut v6s = Vec::new();
        for item in list.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            if item.parse::<std::net::Ipv4Addr>().is_ok() {
                v4s.push(item.to_owned());
            } else if item.parse::<std::net::Ipv6Addr>().is_ok() {
                v6s.push(item.to_owned());
            } else {
                bail!("invalid IP address '{item}'");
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

fn build_rpc_client(driver: &DefaultDriver, socket_path: &Path) -> Client {
    ClientBuilder::new()
        .retry_timeout(RPC_RETRY_INTERVAL)
        .build(driver, UnixDialier::new(driver.clone(), socket_path))
}

async fn wait_or_kill_process_async(
    driver: &DefaultDriver,
    mut process_wait: PolledWait<OwnedHandle>,
    timeout: Duration,
    log_path: &Path,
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
        log_line(log_path, "openvmm.exe did not exit within timeout; killing");
        let _ = win32::terminate_process(process_wait.get().as_handle(), 1);
        let _ = process_wait.wait().await;
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use futures::executor::block_on;
    use pal_async::DefaultPool;
    use std::sync::atomic::AtomicUsize;
    use std::thread::JoinHandle;
    use unix_socket::UnixListener;

    pub(crate) struct MockServerHarness {
        pub worker: Option<OpenVmmWorker>,
        pub shutdown_calls: Arc<AtomicUsize>,
        pub wait_calls: Arc<AtomicUsize>,
        pub teardown_calls: Arc<AtomicUsize>,
        pub quit_calls: Arc<AtomicUsize>,
        cancel_send: Option<mesh::OneshotSender<()>>,
        halt_send: Option<mesh::Sender<()>>,
        server_task: Option<Task<()>>,
        handler_task: Option<Task<()>>,
        server_driver: Option<DefaultDriver>,
        server_pool: Option<JoinHandle<()>>,
        _tempdir: tempfile::TempDir,
    }

    impl MockServerHarness {
        pub(crate) fn start(process_id: u32, accept_acpi_shutdown: bool) -> Self {
            Self::start_with_options(process_id, accept_acpi_shutdown, true, None)
        }

        pub(crate) fn start_with_options(
            process_id: u32,
            accept_acpi_shutdown: bool,
            halt_on_shutdown: bool,
            on_event: Option<WorkerEventCallback>,
        ) -> Self {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let sock_path = tempdir.path().join("mock-worker.sock");
            let log_path = tempdir.path().join("adapter-mock.log");
            let listener = UnixListener::bind(&sock_path).expect("bind mock unix socket");

            let (server_pool, server_driver) = DefaultPool::spawn_on_thread("mock-server-pool");
            let mut server = mesh_rpc::Server::new();
            let service_recv = server.add_service::<vmservice::Vm>();

            let run_driver = server_driver.clone();
            let (cancel_send, cancel_recv) = mesh::oneshot();
            let server_task = server_driver.spawn("mock-server", async move {
                let _ = server.run(&run_driver, listener, cancel_recv).await;
            });

            let shutdown_calls = Arc::new(AtomicUsize::new(0));
            let wait_calls = Arc::new(AtomicUsize::new(0));
            let teardown_calls = Arc::new(AtomicUsize::new(0));
            let quit_calls = Arc::new(AtomicUsize::new(0));

            let sc = Arc::clone(&shutdown_calls);
            let wc = Arc::clone(&wait_calls);
            let tc = Arc::clone(&teardown_calls);
            let qc = Arc::clone(&quit_calls);

            // `WaitVm` stays pending until the guest "halts": an accepted
            // `ShutdownVm`, a `TeardownVm`, or an explicit `trigger_guest_halt`.
            let (halt_send, halt_recv) = mesh::channel::<()>();
            enum MockEvent {
                Request(Box<vmservice::Vm>),
                Halt,
            }
            let mut events = futures::stream::select(
                service_recv.map(|(_ctx, req)| MockEvent::Request(Box::new(req))),
                halt_recv.map(|()| MockEvent::Halt),
            );

            let handler_task = server_driver.spawn("mock-handler", async move {
                let mut state = vmservice::VmState::Paused;
                let mut halted = false;
                let mut pending_wait = None;
                let halt = |halted: &mut bool,
                            pending_wait: &mut Option<
                    mesh::OneshotSender<Result<(), mesh_rpc::service::Status>>,
                >| {
                    *halted = true;
                    if let Some(resp) = pending_wait.take() {
                        resp.send(Ok(()));
                    }
                };
                while let Some(event) = events.next().await {
                    let req = match event {
                        MockEvent::Request(req) => *req,
                        MockEvent::Halt => {
                            state = vmservice::VmState::Halted;
                            halt(&mut halted, &mut pending_wait);
                            continue;
                        }
                    };
                    match req {
                        vmservice::Vm::ResumeVm((), resp) => {
                            state = vmservice::VmState::Running;
                            resp.send(Ok(()));
                        }
                        vmservice::Vm::PauseVm((), resp) => {
                            state = vmservice::VmState::Paused;
                            resp.send(Ok(()));
                        }
                        vmservice::Vm::PropertiesVm(_req, resp) => {
                            resp.send(Ok(vmservice::PropertiesVmResponse {
                                state: state as i32,
                                ..Default::default()
                            }));
                        }
                        vmservice::Vm::ShutdownVm(_req, resp) => {
                            sc.fetch_add(1, Ordering::SeqCst);
                            if accept_acpi_shutdown {
                                state = vmservice::VmState::Halted;
                                resp.send(Ok(()));
                                if halt_on_shutdown {
                                    halt(&mut halted, &mut pending_wait);
                                }
                            } else {
                                resp.send(Err(mesh_rpc::service::Status {
                                    code: mesh_rpc::service::Code::FailedPrecondition as i32,
                                    message: "acpi shutdown unsupported".to_owned(),
                                    details: Vec::new(),
                                }));
                            }
                        }
                        vmservice::Vm::WaitVm((), resp) => {
                            wc.fetch_add(1, Ordering::SeqCst);
                            if halted {
                                resp.send(Ok(()));
                            } else {
                                pending_wait = Some(resp);
                            }
                        }
                        vmservice::Vm::TeardownVm((), resp) => {
                            tc.fetch_add(1, Ordering::SeqCst);
                            state = vmservice::VmState::Uninitialized;
                            resp.send(Ok(()));
                            halt(&mut halted, &mut pending_wait);
                        }
                        vmservice::Vm::Quit((), resp) => {
                            qc.fetch_add(1, Ordering::SeqCst);
                            resp.send(Ok(()));
                            break;
                        }
                        _ => {}
                    }
                }
            });

            let runtime = SharedRuntimeLease::acquire();
            let client_driver = runtime.driver();
            let client = build_rpc_client(&client_driver, &sock_path);
            let worker = OpenVmmWorker::from_test_connection(
                process_id, client, runtime, sock_path, log_path, on_event,
            );

            Self {
                worker: Some(worker),
                shutdown_calls,
                wait_calls,
                teardown_calls,
                quit_calls,
                cancel_send: Some(cancel_send),
                halt_send: Some(halt_send),
                server_task: Some(server_task),
                handler_task: Some(handler_task),
                server_driver: Some(server_driver),
                server_pool: Some(server_pool),
                _tempdir: tempdir,
            }
        }

        pub(crate) fn worker(&self) -> &OpenVmmWorker {
            self.worker.as_ref().expect("worker")
        }

        /// Simulates a guest-initiated halt: completes any pending `WaitVm`.
        pub(crate) fn trigger_guest_halt(&self) {
            self.halt_send.as_ref().expect("halt sender").send(());
        }

        /// Destroys the worker and waits for all of its tasks.
        pub(crate) fn destroy_worker(&mut self) {
            if let Some(worker) = self.worker.take() {
                block_on(worker.destroy());
            }
        }

        pub(crate) fn shutdown_server(mut self) {
            self.destroy_worker();
            self.halt_send.take();
            if let Some(send) = self.cancel_send.take() {
                send.send(());
            }
            if let Some(task) = self.server_task.take() {
                block_on(task);
            }
            if let Some(task) = self.handler_task.take() {
                block_on(task);
            }
            self.server_driver.take();
            if let Some(pool) = self.server_pool.take() {
                pool.join().expect("join mock server pool");
            }
        }
    }

    impl Drop for MockServerHarness {
        fn drop(&mut self) {
            self.destroy_worker();
            self.halt_send.take();
            if let Some(send) = self.cancel_send.take() {
                send.send(());
            }
            if let Some(task) = self.server_task.take() {
                block_on(task);
            }
            if let Some(task) = self.handler_task.take() {
                block_on(task);
            }
            self.server_driver.take();
            if let Some(pool) = self.server_pool.take() {
                let _ = pool.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win32::hr_from_win32;
    use futures::executor::block_on;
    use pal_async::DefaultPool;
    use unix_socket::UnixListener;

    #[test]
    fn ic_status_cache_defaults_then_closes() {
        let cache = IcStatusCache::default();
        assert_eq!(cache.get(), Some(IcStatus::default()));

        let snapshot = IcStatus {
            heartbeat: HeartbeatInfo {
                status: HeartbeatStatus::Ok,
                app_state: HeartbeatAppState::Healthy,
            },
            kvp_connected: true,
            shutdown_connected: true,
        };
        cache.store(snapshot);
        assert_eq!(cache.get(), Some(snapshot));

        cache.close();
        assert_eq!(cache.get(), None);
        cache.store(snapshot);
        assert_eq!(cache.get(), None);
    }

    #[test]
    fn kvp_ip_info_format_parse_roundtrip() {
        let formatted = FormattedKvpIpInfo {
            address_family: 0x03,
            dhcp_enabled: true,
            origins: vec![0, 0],
            ip_addresses: "10.0.0.5;fe80::1".into(),
            subnets: "255.255.255.0;64".into(),
            gateways: "10.0.0.1;fe80::fffe".into(),
            dns_servers: "10.0.0.2".into(),
        };
        let parsed = parse_formatted_kvp_ip_info(&formatted).expect("parse");
        assert!(parsed.ipv4_enabled && parsed.ipv6_enabled && parsed.dhcp_enabled);
        assert_eq!(parsed.ipv4_addresses.len(), 1);
        assert_eq!(parsed.ipv6_addresses[0].prefix_length, 64);
        assert_eq!(parsed.ipv6_gateways, vec!["fe80::fffe".to_owned()]);
        assert_eq!(format_kvp_ip_info(parsed), formatted);

        let bad = FormattedKvpIpInfo {
            ip_addresses: "not-an-ip".into(),
            ..formatted
        };
        assert!(parse_formatted_kvp_ip_info(&bad).is_err());
    }

    #[test]
    fn ttrpc_client_roundtrips_vmservice_rpcs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("test-vmservice.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

        let (pool_thread, driver) = DefaultPool::spawn_on_thread("ttrpc-test-pool");
        let mut server = mesh_rpc::Server::new();
        let mut service_recv = server.add_service::<vmservice::Vm>();

        let server_driver = driver.clone();
        let (server_cancel_send, server_cancel_recv) = mesh::oneshot();
        let server_task = driver.spawn("mock-vmservice-server", async move {
            let _ = server
                .run(&server_driver, listener, server_cancel_recv)
                .await;
        });

        let handler_task = driver.spawn("mock-vmservice-handler", async move {
            let mut state = vmservice::VmState::Uninitialized;
            while let Some((_ctx, req)) = service_recv.next().await {
                match req {
                    vmservice::Vm::CapabilitiesVm((), resp) => {
                        resp.send(Ok(vmservice::CapabilitiesVmResponse {
                            supported_resources: vec![],
                            supported_guest_os: vec![
                                vmservice::capabilities_vm_response::SupportedGuestOs::Linux as i32,
                            ],
                        }));
                    }
                    vmservice::Vm::CreateVm(_req, resp) => {
                        state = vmservice::VmState::Paused;
                        resp.send(Ok(()));
                    }
                    vmservice::Vm::ResumeVm((), resp) => {
                        state = vmservice::VmState::Running;
                        resp.send(Ok(()));
                    }
                    vmservice::Vm::PauseVm((), resp) => {
                        state = vmservice::VmState::Paused;
                        resp.send(Ok(()));
                    }
                    vmservice::Vm::PropertiesVm(_req, resp) => {
                        resp.send(Ok(vmservice::PropertiesVmResponse {
                            state: state as i32,
                            ..Default::default()
                        }));
                    }
                    vmservice::Vm::TeardownVm((), resp) => {
                        state = vmservice::VmState::Uninitialized;
                        resp.send(Ok(()));
                    }
                    vmservice::Vm::Quit((), resp) => {
                        resp.send(Ok(()));
                        break;
                    }
                    _ => {}
                }
            }
        });

        let client = build_rpc_client(&driver, &sock_path);

        let caps = block_on(
            client
                .call()
                .timeout(Some(Duration::from_secs(5)))
                .wait_ready(true)
                .start(vmservice::Vm::CapabilitiesVm, ()),
        )
        .expect("CapabilitiesVm");
        assert_eq!(caps.supported_guest_os.len(), 1);

        block_on(client.call().start(
            vmservice::Vm::CreateVm,
            vmservice::CreateVmRequest::default(),
        ))
        .expect("CreateVm");

        block_on(client.call().start(vmservice::Vm::ResumeVm, ())).expect("ResumeVm");

        let props = block_on(client.call().start(
            vmservice::Vm::PropertiesVm,
            vmservice::PropertiesVmRequest { types: Vec::new() },
        ))
        .expect("PropertiesVm");
        assert_eq!(props.state, vmservice::VmState::Running as i32);

        block_on(client.call().start(vmservice::Vm::PauseVm, ())).expect("PauseVm");
        block_on(client.call().start(vmservice::Vm::TeardownVm, ())).expect("TeardownVm");
        block_on(client.call().start(vmservice::Vm::Quit, ())).expect("Quit");

        block_on(client.shutdown());
        server_cancel_send.send(());
        block_on(server_task);
        block_on(handler_task);
        drop(driver);
        pool_thread.join().expect("join pool thread");
    }

    #[test]
    fn ttrpc_client_retries_until_delayed_server_binds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("delayed-vmservice.sock");

        let (pool_thread, driver) = DefaultPool::spawn_on_thread("ttrpc-retry-test-pool");
        let client = build_rpc_client(&driver, &sock_path);

        let server_sock = sock_path.clone();
        let server_driver = driver.clone();
        let (server_cancel_send, server_cancel_recv) = mesh::oneshot();
        let server_thread = std::thread::spawn(move || {
            // Simulate openvmm.exe starting up and binding after the client's first dial fails.
            std::thread::sleep(Duration::from_millis(150));
            let listener = UnixListener::bind(&server_sock).expect("bind delayed unix socket");
            let mut server = mesh_rpc::Server::new();
            let mut service_recv = server.add_service::<vmservice::Vm>();
            let run_driver = server_driver.clone();
            let server_task = server_driver.spawn("delayed-server", async move {
                let _ = server.run(&run_driver, listener, server_cancel_recv).await;
            });
            let handler_task = server_driver.spawn("delayed-handler", async move {
                if let Some((_ctx, vmservice::Vm::CapabilitiesVm((), resp))) =
                    service_recv.next().await
                {
                    resp.send(Ok(vmservice::CapabilitiesVmResponse::default()));
                }
            });
            (server_task, handler_task)
        });

        let caps = block_on(
            client
                .call()
                .timeout(Some(Duration::from_secs(3)))
                .wait_ready(true)
                .start(vmservice::Vm::CapabilitiesVm, ()),
        )
        .expect("CapabilitiesVm should succeed after retry");
        assert!(caps.supported_guest_os.is_empty());

        let (server_task, handler_task) = server_thread.join().expect("join server starter");
        block_on(client.shutdown());
        server_cancel_send.send(());
        block_on(server_task);
        block_on(handler_task);
        drop(driver);
        pool_thread.join().expect("join pool thread");
    }

    #[test]
    fn worker_lifecycle_and_acpi_shutdown_wait_vm() {
        let mut harness = test_support::MockServerHarness::start(4242, true);
        let worker = harness.worker();
        assert_eq!(worker.process_id(), 4242);

        block_on(async {
            worker.run(WorkerOp::Start).await.expect("start");
            assert_eq!(
                worker.query_state().await.expect("query_state"),
                VmState::Running
            );

            worker.run(WorkerOp::Pause).await.expect("pause");
            assert_eq!(
                worker.query_state().await.expect("query_state"),
                VmState::Paused
            );

            worker.run(WorkerOp::Resume).await.expect("resume");
            assert_eq!(
                worker.query_state().await.expect("query_state"),
                VmState::Running
            );

            worker
                .run(WorkerOp::Shutdown { force: false })
                .await
                .expect("cooperative shutdown");
        });
        assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.wait_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);

        harness.destroy_worker();
        assert_eq!(harness.quit_calls.load(Ordering::SeqCst), 1);
        harness.shutdown_server();
    }

    #[test]
    fn worker_drop_without_power_off_tears_down_cleanly() {
        let mut harness = test_support::MockServerHarness::start(5151, false);
        let worker = harness.worker();
        block_on(worker.run(WorkerOp::Start)).expect("start");

        // Destroy directly without calling power_off() first.
        harness.destroy_worker();
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.quit_calls.load(Ordering::SeqCst), 1);
        harness.shutdown_server();
    }

    #[test]
    fn post_power_off_lifecycle_operations_are_rejected_cleanly() {
        let mut harness = test_support::MockServerHarness::start(5252, true);
        let worker = harness.worker();
        block_on(worker.run(WorkerOp::PowerOff)).expect("first power_off");
        // Second power_off remains cleanly idempotent.
        block_on(worker.run(WorkerOp::PowerOff)).expect("idempotent power_off");
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);

        // Operations requiring a created VM fail cleanly with recorded diagnostics.
        let err = block_on(worker.run(WorkerOp::Start)).expect_err("start after power off");
        assert_eq!(err.hr, hr_from_win32(ERROR_INVALID_STATE));
        assert!(worker.last_error().contains("already been torn down"));
        assert!(block_on(worker.run(WorkerOp::Pause)).is_err());
        assert!(block_on(worker.run(WorkerOp::Resume)).is_err());
        assert!(
            block_on(worker.run(WorkerOp::GuestShutdown {
                operation: GuestPowerOp::Reboot,
                force: true,
            }))
            .is_err()
        );

        harness.destroy_worker();
        harness.shutdown_server();
    }

    #[test]
    fn graceful_shutdown_rejection_does_not_force_teardown() {
        let mut harness = test_support::MockServerHarness::start(6262, false);
        let worker = harness.worker();
        block_on(worker.run(WorkerOp::Start)).expect("start");

        // Graceful shutdown (force=false) must fail without calling TeardownVm.
        assert!(block_on(worker.run(WorkerOp::Shutdown { force: false })).is_err());
        assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            block_on(worker.query_state()).expect("still running"),
            VmState::Running
        );

        // Forced shutdown (force=true) explicitly tears down the VM.
        block_on(worker.run(WorkerOp::Shutdown { force: true })).expect("forced shutdown");
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);

        harness.destroy_worker();
        harness.shutdown_server();
    }

    #[test]
    fn cancel_aborts_queued_and_in_flight_ops_then_power_off_succeeds() {
        // The guest accepts ACPI shutdown but never halts, so the graceful
        // shutdown stays in flight until cancelled.
        let mut harness =
            test_support::MockServerHarness::start_with_options(9191, true, false, None);
        let worker = harness.worker();
        block_on(async {
            worker.run(WorkerOp::Start).await.expect("start");
            let (shutdown_id, shutdown) = worker.submit(WorkerOp::Shutdown { force: false });
            let (pause_id, pause) = worker.submit(WorkerOp::Pause);
            assert!(pause_id > shutdown_id);
            // Cancel only after openvmm.exe has accepted the ACPI request.
            while harness.shutdown_calls.load(Ordering::SeqCst) == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }

            worker.cancel(pause_id);
            worker.cancel(shutdown_id);
            assert!(shutdown.await.is_err());
            assert!(pause.await.is_err());
            assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 0);

            let (_, power_off) = worker.submit(WorkerOp::PowerOff);
            let first = power_off.await.expect("power off after cancel");
            // A late cancel for a completed op is a no-op.
            worker.cancel(shutdown_id);
            let (_, again) = worker.submit(WorkerOp::PowerOff);
            let second = again.await.expect("idempotent power off");
            assert!(second.sequence > first.sequence);
        });
        assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);
        harness.destroy_worker();
        harness.shutdown_server();
    }

    #[test]
    fn generate_nonce_hex_produces_unique_32_hex_chars() {
        let a = generate_nonce_hex().expect("nonce a");
        let b = generate_nonce_hex().expect("nonce b");
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 32);
        assert!(a.bytes().all(|ch| ch.is_ascii_hexdigit()));
        assert_ne!(a, b);

        // Verify per-VM runtime socket path fits comfortably under Win32 AF_UNIX
        // SUN_LEN (107 bytes) even for the default ProgramData directory.
        let default_sock = PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Hyper-V\OpenVmm")
            .join("run")
            .join(&a)
            .join("rpc.sock");
        assert!(default_sock.to_str().expect("utf8").len() <= MAX_AF_UNIX_PATH_BYTES);
    }

    #[test]
    fn guest_initiated_halt_fires_event_callback() {
        let (tx, mut rx) = mesh::channel::<WorkerEvent>();
        let cb: WorkerEventCallback = Arc::new(move |event| tx.send(event));

        let harness =
            test_support::MockServerHarness::start_with_options(8888, true, true, Some(cb));
        harness.trigger_guest_halt();
        let event = block_on(rx.next()).expect("guest halt event should fire");
        assert_eq!(event.kind, WorkerEventKind::GuestHalted);
        harness.shutdown_server();
    }

    #[test]
    fn guest_halt_and_op_completions_share_one_sequence() {
        let (tx, mut rx) = mesh::channel::<WorkerEvent>();
        let cb: WorkerEventCallback = Arc::new(move |event| tx.send(event));
        let mut harness =
            test_support::MockServerHarness::start_with_options(8989, true, false, Some(cb));
        let worker = harness.worker();

        let start = block_on(worker.run(WorkerOp::Start)).expect("start");
        harness.trigger_guest_halt();
        let halt = block_on(rx.next()).expect("halt event");
        assert_eq!(halt.kind, WorkerEventKind::GuestHalted);
        let pause = block_on(worker.run(WorkerOp::Pause)).expect("pause");
        // A host stop after the guest halted completes without waiting.
        let shutdown = block_on(worker.run(WorkerOp::Shutdown { force: false })).expect("shutdown");
        assert!(start.sequence < halt.sequence, "{start:?} {halt:?}");
        assert!(halt.sequence < pause.sequence, "{halt:?} {pause:?}");
        assert!(pause.sequence < shutdown.sequence);

        harness.destroy_worker();
        // The halt is not re-reported, and nothing follows destroy.
        assert!(rx.try_recv().is_err());
        harness.shutdown_server();
    }

    #[test]
    fn resolve_com1_connect_respects_mode_and_auto_detection() {
        let missing = PathBuf::from(format!(
            r"\\.\pipe\ov-test-mode-{}",
            generate_nonce_hex().expect("nonce")
        ));
        assert!(!resolve_com1_connect(SerialPipeMode::Auto, None).expect("none"));
        assert!(!resolve_com1_connect(SerialPipeMode::Auto, Some(&missing)).expect("auto missing"));
        assert!(
            !resolve_com1_connect(SerialPipeMode::ServerOnly, Some(&missing)).expect("server only")
        );
        assert!(
            resolve_com1_connect(SerialPipeMode::ClientOnly, Some(&missing)).expect("client only")
        );
    }

    #[test]
    fn guest_shutdown_sends_hyperv_ic_power_operations_without_teardown() {
        let mut harness =
            test_support::MockServerHarness::start_with_options(7777, true, true, None);
        let worker = harness.worker();

        block_on(worker.run(WorkerOp::GuestShutdown {
            operation: GuestPowerOp::PowerOff,
            force: true,
        }))
        .expect("Hyper-V IC power-off");
        block_on(worker.run(WorkerOp::GuestShutdown {
            operation: GuestPowerOp::Reboot,
            force: true,
        }))
        .expect("Hyper-V IC reboot");
        block_on(worker.run(WorkerOp::GuestShutdown {
            operation: GuestPowerOp::Hibernate,
            force: false,
        }))
        .expect("Hyper-V IC hibernate");

        assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 3);
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 0);

        harness.destroy_worker();
        harness.shutdown_server();
    }
}
