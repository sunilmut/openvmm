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
//! - Teardown is explicit: [`OpenVmmWorker::destroy`] stops the actor, tears
//!   down the VM, and waits for every per-VM task, after which no callback
//!   can fire. The shared `DefaultPool` thread shuts down when the last lease
//!   drops.

use crate::config::GuestPowerOp;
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
        // TODO: confirm that the existing pipe server is trusted before
        // choosing client mode. A busy or access-denied probe shows only that
        // some process owns the name; an untrusted local process could have
        // claimed it first.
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

/// Adapter-assigned identifier of an accepted state operation.
pub type OpId = u64;

/// State-changing operation executed in order by the per-VM actor.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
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
        }
    }

    /// Upper bound for the whole operation, including every RPC it issues.
    fn timeout(&self) -> Duration {
        match self {
            Self::Initialize => RPC_CONNECT_TIMEOUT + RPC_CALL_TIMEOUT,
            Self::Shutdown { force: false } => SHUTDOWN_WAIT_TIMEOUT + 2 * RPC_CALL_TIMEOUT,
            _ => RPC_CALL_TIMEOUT + OP_TIMEOUT_SLACK,
        }
    }

    /// Operations after which a guest halt is expected and not reported.
    fn stops_vm(&self) -> bool {
        matches!(self, Self::Shutdown { .. } | Self::PowerOff)
    }
}

/// Unsolicited worker event kinds.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum WorkerEventKind {
    /// The guest halted on its own, outside a host-requested stop.
    GuestHalted,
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
    actor_task: Option<Task<()>>,
    event_task: Option<Task<()>>,
    // Declared last so the tasks above are released before this lease.
    _runtime: SharedRuntimeLease,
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

struct WorkerLaunchPaths {
    vm_sid: Option<String>,
    log_suffix: String,
    adapter_log_path: PathBuf,
    com2_log_path: PathBuf,
    com2_pipe_path: String,
    runtime_dir: PathBuf,
    socket_path: PathBuf,
    worker_log_path: PathBuf,
    dir_guard: RuntimeDirGuard,
}

struct WorkerLogPaths {
    log_suffix: String,
    adapter_log_path: PathBuf,
    com2_log_path: PathBuf,
    worker_log_path: PathBuf,
}

struct SpawnedWorker {
    process_id: u32,
    process_handle: OwnedHandle,
    job_handle: Job,
    process_wait: PolledWait<OwnedHandle>,
    runtime: SharedRuntimeLease,
    driver: DefaultDriver,
}

struct ActorStart {
    process_id: u32,
    process_handle: OwnedHandle,
    runtime: SharedRuntimeLease,
    init: ActorInit,
    log_suffix: String,
}

struct ActorBuildResources {
    driver: DefaultDriver,
    event_tx: Option<mesh::Sender<WorkerEvent>>,
    last_error: Arc<Mutex<String>>,
    req_rx: mesh::Receiver<WorkerRpc>,
    control_rx: mesh::Receiver<WorkerControl>,
}

struct ActorComponents {
    job_handle: Option<OwnedHandle>,
    last_error: Arc<Mutex<String>>,
    req_tx: mesh::Sender<WorkerRpc>,
    control_tx: mesh::Sender<WorkerControl>,
    query: Arc<QueryClient>,
    actor_task: Task<()>,
    event_task: Option<Task<()>>,
}

fn prepare_log_directory(config: &WorkerConfig) -> anyhow::Result<Option<String>> {
    win32::reject_reparse_point(&config.log_directory)
        .context("log_directory must not be a reparse point")?;
    std::fs::create_dir_all(&config.log_directory).with_context(|| {
        format!(
            "failed to create log directory '{}'",
            config.log_directory.display()
        )
    })?;

    // TODO: apply the protected DACL even without a worker token. Until then
    // the directory keeps the ACL inherited from its parent, so the
    // check-then-use guard in `win32::reject_reparse_point` is not protected.
    if config.worker_process_token.is_none() {
        return Ok(None);
    }

    win32::set_protected_directory_dacl(&config.log_directory, None).with_context(|| {
        format!(
            "failed to apply protected DACL to log directory '{}'",
            config.log_directory.display()
        )
    })?;
    config
        .worker_process_token
        .as_ref()
        .map(|token| win32::get_token_user_sid_string(token.as_handle()))
        .transpose()
        .context("failed to read SID from worker_process_token")
}

fn ensure_runtime_root(log_directory: &Path) -> anyhow::Result<PathBuf> {
    let run_root = log_directory.join("run");
    win32::reject_reparse_point(&run_root).context("run root must not be a reparse point")?;
    std::fs::create_dir_all(&run_root).with_context(|| {
        format!(
            "failed to create runtime root directory '{}'",
            run_root.display()
        )
    })?;
    Ok(run_root)
}

fn create_runtime_dir_guard(
    runtime_dir: &Path,
    socket_path: &Path,
    vm_sid: Option<&str>,
) -> anyhow::Result<RuntimeDirGuard> {
    win32::create_protected_directory(runtime_dir, vm_sid).with_context(|| {
        format!(
            "failed to create protected runtime directory '{}'",
            runtime_dir.display()
        )
    })?;
    Ok(RuntimeDirGuard::new(
        runtime_dir.to_owned(),
        socket_path.to_owned(),
    ))
}

fn validate_socket_path(socket_path: &Path) -> anyhow::Result<()> {
    let socket_path_len = socket_path
        .to_str()
        .context("socket path is not valid UTF-8")?
        .len();
    if socket_path_len > MAX_AF_UNIX_PATH_BYTES {
        bail!(
            "AF_UNIX socket path length ({socket_path_len}) exceeds Win32 SUN_LEN limit ({MAX_AF_UNIX_PATH_BYTES}); use a shorter log_directory"
        );
    }
    Ok(())
}

fn generate_com2_pipe_path() -> anyhow::Result<String> {
    let nonce = generate_nonce_hex()?;
    Ok(format!(r"\\.\pipe\vmms-openvmm-{nonce}-com2"))
}

fn build_log_paths(config: &WorkerConfig, sequence: u64) -> WorkerLogPaths {
    let log_suffix = format!("{}-{sequence}", config.vm_id);
    WorkerLogPaths {
        adapter_log_path: config
            .log_directory
            .join(format!("adapter-{}.log", config.vm_id)),
        com2_log_path: config
            .log_directory
            .join(format!("com2-{}.log", config.vm_id)),
        worker_log_path: config
            .log_directory
            .join(format!("openvmm-{log_suffix}.log")),
        log_suffix,
    }
}

fn build_launch_paths(
    config: &WorkerConfig,
    vm_sid: Option<String>,
) -> anyhow::Result<WorkerLaunchPaths> {
    let sequence = LAUNCH_SEQUENCE.fetch_add(1, Ordering::Relaxed) + 1;
    let run_nonce = generate_nonce_hex()?;
    let logs = build_log_paths(config, sequence);
    let com2_pipe_path = generate_com2_pipe_path()?;
    let run_root = ensure_runtime_root(&config.log_directory)?;
    let runtime_dir = run_root.join(run_nonce);
    let socket_path = runtime_dir.join("rpc.sock");
    validate_socket_path(&socket_path)?;
    let dir_guard = create_runtime_dir_guard(&runtime_dir, &socket_path, vm_sid.as_deref())?;

    for path in [
        &logs.adapter_log_path,
        &logs.com2_log_path,
        &logs.worker_log_path,
    ] {
        win32::reject_reparse_point(path)?;
    }

    Ok(WorkerLaunchPaths {
        vm_sid,
        log_suffix: logs.log_suffix,
        adapter_log_path: logs.adapter_log_path,
        com2_log_path: logs.com2_log_path,
        com2_pipe_path,
        runtime_dir,
        socket_path,
        worker_log_path: logs.worker_log_path,
        dir_guard,
    })
}

fn log_nic_launch_details(config: &WorkerConfig, path: &Path) {
    for (index, nic) in config.nics.iter().enumerate() {
        log_line(
            path,
            &format!(
                "  Nic[{index}]=id:{} mac:{} switch:{} port:{}",
                nic.nic_id, nic.mac_address, nic.switch_id, nic.port_id
            ),
        );
    }
}

fn log_launch_identity(config: &WorkerConfig, paths: &WorkerLaunchPaths) {
    log_line(
        &paths.adapter_log_path,
        &format!(
            "CreateWorker: starting OpenVMM worker for VM {}",
            config.vm_id
        ),
    );
    log_line(
        &paths.adapter_log_path,
        &format!("  OpenVmmPath={}", config.openvmm_path.display()),
    );
    log_line(
        &paths.adapter_log_path,
        &format!("  FirmwarePath={}", config.firmware_path.display()),
    );
    if let Some(sid) = &paths.vm_sid {
        log_line(&paths.adapter_log_path, &format!("  WorkerTokenSid={sid}"));
    }
    if let Some(com1) = &config.com1_pipe_path {
        log_line(
            &paths.adapter_log_path,
            &format!("  Com1PipePath={}", com1.display()),
        );
    }
}

fn log_disk_details(config: &WorkerConfig, path: &Path) {
    for disk in &config.scsi_disks {
        log_line(
            path,
            &format!(
                "  ScsiDisk[{}:{}]={} (read_only={})",
                disk.controller,
                disk.lun,
                disk.host_path.display(),
                disk.read_only
            ),
        );
    }
}

fn log_launch_resources(config: &WorkerConfig, path: &Path) {
    log_line(
        path,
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
    log_disk_details(config, path);
    log_nic_launch_details(config, path);
}

fn log_launch_summary(config: &WorkerConfig, paths: &WorkerLaunchPaths) {
    log_launch_identity(config, paths);
    log_launch_resources(config, &paths.adapter_log_path);
    log_line(
        &paths.adapter_log_path,
        &format!("  SocketPath={}", paths.socket_path.display()),
    );
}

fn launch_worker_child(
    config: &WorkerConfig,
    paths: &WorkerLaunchPaths,
) -> anyhow::Result<win32::SpawnedProcess> {
    let rpc_arg = format!("path={},transport=ttrpc", paths.socket_path.display());
    let stderr_log =
        win32::create_worker_stderr_log(&paths.worker_log_path).with_context(|| {
            format!(
                "failed to create worker stderr log '{}'",
                paths.worker_log_path.display()
            )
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
    .with_context(|| format!("failed to launch '{}'", config.openvmm_path.display()))?;
    drop(stderr_log);
    Ok(spawned)
}

fn launch_worker_process(
    config: &WorkerConfig,
    paths: &WorkerLaunchPaths,
) -> anyhow::Result<SpawnedWorker> {
    let spawned = launch_worker_child(config, paths)?;
    let process_id = spawned.process_id;
    let process_handle = win32::duplicate_handle_owned(spawned.process_handle.as_handle())
        .context("DuplicateHandle failed for newly spawned worker process")?;
    log_line(
        &paths.adapter_log_path,
        &format!("Launched openvmm.exe PID={process_id}"),
    );
    let runtime = SharedRuntimeLease::acquire();
    let driver = runtime.driver();
    let process_wait = PolledWait::new(&driver, spawned.process_handle)
        .context("failed to register async process wait for openvmm.exe")?;
    Ok(SpawnedWorker {
        process_id,
        process_handle,
        job_handle: spawned.job_handle,
        process_wait,
        runtime,
        driver,
    })
}

fn create_switch_ports(
    config: &WorkerConfig,
    init_guard: &mut ChildInitGuard,
    adapter_log_path: &Path,
) -> anyhow::Result<()> {
    for (index, nic) in config.nics.iter().enumerate() {
        let port = vmswitch::kernel::SwitchPort::new(&vmswitch::kernel::SwitchPortId {
            switch: nic.switch_id,
            port: nic.port_id,
        })
        .with_context(|| {
            format!(
                "failed to create VMSwitch DIO port switch={} port={} for nic[{index}]",
                nic.switch_id, nic.port_id
            )
        })?;
        log_line(
            adapter_log_path,
            &format!(
                "  Created VMSwitch DIO port for nic[{index}]: switch={} port={}",
                nic.switch_id, nic.port_id
            ),
        );
        init_guard.switch_ports.push(port);
    }
    Ok(())
}

fn build_vm_create_request(
    config: &WorkerConfig,
    paths: &WorkerLaunchPaths,
) -> anyhow::Result<vmservice::CreateVmRequest> {
    let com1_connect =
        resolve_com1_connect(config.com1_pipe_mode, config.com1_pipe_path.as_deref())?;
    if config.com1_pipe_path.is_some() {
        log_line(
            &paths.adapter_log_path,
            &format!(
                "  Com1PipeMode={:?} -> {}",
                config.com1_pipe_mode,
                if com1_connect { "client" } else { "server" }
            ),
        );
    }
    config.to_create_vm_request(&paths.com2_pipe_path, com1_connect)
}

fn build_actor_start(
    config: &WorkerConfig,
    paths: WorkerLaunchPaths,
    spawned: SpawnedWorker,
) -> anyhow::Result<ActorStart> {
    let create_req = build_vm_create_request(config, &paths)?;
    let mut init_guard = ChildInitGuard {
        process_wait: Some(spawned.process_wait),
        job_handle: Some(spawned.job_handle),
        switch_ports: Vec::with_capacity(config.nics.len()),
        dir_guard: Some(paths.dir_guard),
    };
    create_switch_ports(config, &mut init_guard, &paths.adapter_log_path)?;
    let (process_wait, job_handle, switch_ports, runtime_dir, socket_path) = init_guard.disarm();

    Ok(ActorStart {
        process_id: spawned.process_id,
        process_handle: spawned.process_handle,
        runtime: spawned.runtime,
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
            adapter_log_path: paths.adapter_log_path,
            socket_path,
            runtime_dir: Some(runtime_dir),
        },
        log_suffix: paths.log_suffix,
    })
}

fn create_event_forwarder(
    driver: &DefaultDriver,
    callback: Option<WorkerEventCallback>,
    name_suffix: &str,
) -> (Option<mesh::Sender<WorkerEvent>>, Option<Task<()>>) {
    match callback {
        Some(callback) => {
            let (tx, mut rx) = mesh::channel::<WorkerEvent>();
            let task = driver.spawn(format!("openvmm-events-{name_suffix}"), async move {
                while let Some(event) = rx.next().await {
                    callback(event);
                }
            });
            (Some(tx), Some(task))
        }
        None => (None, None),
    }
}

fn create_query_client(
    driver: &DefaultDriver,
    init: &ActorInit,
    last_error: &Arc<Mutex<String>>,
) -> Arc<QueryClient> {
    Arc::new(QueryClient {
        client: build_rpc_client(driver, &init.socket_path),
        last_error: Arc::clone(last_error),
        adapter_log_path: init.adapter_log_path.clone(),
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
        com2: init.com2,
        com2_task: None,
        wait_vm: None,
        halt_waiters: Vec::new(),
        in_flight: None,
        cancelled: BTreeSet::new(),
        event_tx: resources.event_tx,
        last_error: resources.last_error,
        adapter_log_path: init.adapter_log_path,
        socket_path: init.socket_path,
        runtime_dir: init.runtime_dir,
        req_rx: resources.req_rx,
        control_rx: resources.control_rx,
        name_suffix: name_suffix.to_owned(),
        _runtime: SharedRuntimeLease::acquire(),
    }
}

fn build_openvmm_worker(
    process_id: u32,
    process_handle: Option<OwnedHandle>,
    job_handle: Option<OwnedHandle>,
    last_error: Arc<Mutex<String>>,
    req_tx: mesh::Sender<WorkerRpc>,
    control_tx: mesh::Sender<WorkerControl>,
    query: Arc<QueryClient>,
    actor_task: Task<()>,
    event_task: Option<Task<()>>,
    runtime: SharedRuntimeLease,
) -> OpenVmmWorker {
    OpenVmmWorker {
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
        actor_task: Some(actor_task),
        event_task,
        _runtime: runtime,
    }
}

fn create_actor_components(
    driver: &DefaultDriver,
    init: ActorInit,
    on_event: Option<WorkerEventCallback>,
    name_suffix: &str,
) -> ActorComponents {
    let last_error = Arc::new(Mutex::new(String::new()));
    let query = create_query_client(driver, &init, &last_error);
    let (req_tx, req_rx) = mesh::channel();
    let (control_tx, control_rx) = mesh::channel();
    let (event_tx, event_task) = create_event_forwarder(driver, on_event, name_suffix);
    let job_handle = duplicate_job_handle(&init);
    let actor = build_worker_actor(
        init,
        name_suffix,
        ActorBuildResources {
            driver: driver.clone(),
            event_tx,
            last_error: Arc::clone(&last_error),
            req_rx,
            control_rx,
        },
    );
    let actor_task = driver.spawn(format!("openvmm-worker-{name_suffix}"), actor.run());

    ActorComponents {
        job_handle,
        last_error,
        req_tx,
        control_tx,
        query,
        actor_task,
        event_task,
    }
}

fn duplicate_job_handle(init: &ActorInit) -> Option<OwnedHandle> {
    // The host can hold the job independently of the adapter to keep the worker contained.
    init.job
        .as_ref()
        .and_then(|job| win32::duplicate_handle_owned(job.as_handle()).ok())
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
        let vm_sid = prepare_log_directory(&config)?;
        let paths = build_launch_paths(&config, vm_sid)?;
        log_launch_summary(&config, &paths);
        let spawned = launch_worker_process(&config, &paths)?;
        let start = build_actor_start(&config, paths, spawned)?;
        Ok(Self::start_actor(
            start.process_id,
            Some(start.process_handle),
            start.runtime,
            start.init,
            config.on_event,
            &start.log_suffix,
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
        let components = create_actor_components(&driver, init, on_event, name_suffix);
        build_openvmm_worker(
            process_id,
            process_handle,
            components.job_handle,
            components.last_error,
            components.req_tx,
            components.control_tx,
            components.query,
            components.actor_task,
            components.event_task,
            runtime,
        )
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
    create_req: Option<vmservice::CreateVmRequest>,
    com2: Option<Com2Capture>,
    adapter_log_path: PathBuf,
    socket_path: PathBuf,
    runtime_dir: Option<PathBuf>,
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
    OpDone(anyhow::Result<()>),
    Request(Option<WorkerRpc>),
}

/// Per-VM actor. Runs at most one state operation at a time, in submission
/// order, while it keeps handling cancellation, guest halt, and process exit.
struct WorkerActor {
    driver: DefaultDriver,
    client: Arc<Client>,
    process_wait: Option<PolledWait<OwnedHandle>>,
    job: Option<Job>,
    switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    create_req: Option<vmservice::CreateVmRequest>,
    status: WorkerActorStatus,
    com2: Option<Com2Capture>,
    com2_task: Option<Task<()>>,
    /// Outstanding `WaitVM` call; resolves when the guest halts.
    wait_vm: Option<mesh_rpc::client::Call<()>>,
    halt_waiters: Vec<mesh::OneshotSender<()>>,
    in_flight: Option<InFlight>,
    /// Cancel requests for operations that are still queued.
    cancelled: BTreeSet<OpId>,
    event_tx: Option<mesh::Sender<WorkerEvent>>,
    last_error: Arc<Mutex<String>>,
    adapter_log_path: PathBuf,
    socket_path: PathBuf,
    runtime_dir: Option<PathBuf>,
    req_rx: mesh::Receiver<WorkerRpc>,
    control_rx: mesh::Receiver<WorkerControl>,
    name_suffix: String,
    // Keeps the shared runtime referenced until the actor has fully cleaned up.
    _runtime: SharedRuntimeLease,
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
        let sequence = self.status.next_sequence;
        self.status.next_sequence += 1;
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
            let err = anyhow::anyhow!("operation {op_id} ({}) was cancelled", op.name());
            self.record_error(&err);
            rpc.complete(Err(OpError::new(E_ABORT, &err)));
            return;
        }
        self.log(&format!("Op {op_id}: {} begin", op.name()));
        match self.build_op(op) {
            Ok(fut) => {
                let fut = with_op_timeout(&self.driver, op, fut);
                self.in_flight = Some(InFlight {
                    op_id,
                    op,
                    rpc,
                    fut,
                });
            }
            Err(err) => {
                let hr = if self.status.process_exited {
                    win32::hr_from_win32(ERROR_PROCESS_ABORTED)
                } else {
                    win32::hr_from_win32(ERROR_INVALID_STATE)
                };
                self.record_error(&err);
                rpc.complete(Err(OpError::new(hr, &err)));
            }
        }
    }

    fn reject_unless_created(&self, op: WorkerOp) -> anyhow::Result<()> {
        if self.status.process_exited {
            bail!(
                "{} rejected: openvmm.exe worker process has exited",
                op.name()
            );
        }
        if !self.status.vm_created {
            if self.create_req.is_some() {
                bail!("{} rejected: VM has not been initialized", op.name());
            }
            bail!("{} rejected: VM has already been torn down", op.name());
        }
        Ok(())
    }

    fn build_op(&mut self, op: WorkerOp) -> anyhow::Result<OpFuture> {
        let client = Arc::clone(&self.client);
        Ok(match op {
            WorkerOp::Initialize => self.build_initialize_op(client)?,
            WorkerOp::Start | WorkerOp::Resume => self.build_resume_op(client, op)?,
            WorkerOp::Pause => self.build_pause_op(client, op)?,
            WorkerOp::GuestShutdown { operation, force } => {
                self.build_guest_shutdown_op(client, op, operation, force)?
            }
            WorkerOp::Shutdown { force: false } => self.build_graceful_shutdown_op(client, op)?,
            WorkerOp::Shutdown { force: true } | WorkerOp::PowerOff => {
                self.build_forced_shutdown_op(client)
            }
        })
    }

    fn build_initialize_op(&mut self, client: Arc<Client>) -> anyhow::Result<OpFuture> {
        if self.status.process_exited {
            bail!("Initialize rejected: openvmm.exe worker process has exited");
        }
        let req = self
            .create_req
            .take()
            .context("Initialize rejected: VM is already initialized")?;
        self.status.needs_teardown = true;
        Ok(Box::pin(initialize_vm(
            client,
            req,
            self.adapter_log_path.clone(),
        )))
    }

    fn build_resume_op(&self, client: Arc<Client>, op: WorkerOp) -> anyhow::Result<OpFuture> {
        self.reject_unless_created(op)?;
        Ok(Box::pin(call_empty(
            client,
            vmservice::Vm::ResumeVm,
            "ResumeVM",
        )))
    }

    fn build_pause_op(&self, client: Arc<Client>, op: WorkerOp) -> anyhow::Result<OpFuture> {
        self.reject_unless_created(op)?;
        Ok(Box::pin(call_empty(
            client,
            vmservice::Vm::PauseVm,
            "PauseVM",
        )))
    }

    fn build_guest_shutdown_op(
        &self,
        client: Arc<Client>,
        op: WorkerOp,
        operation: GuestPowerOp,
        force: bool,
    ) -> anyhow::Result<OpFuture> {
        self.reject_unless_created(op)?;
        Ok(Box::pin(guest_shutdown(client, operation, force)))
    }

    fn build_graceful_shutdown_op(
        &mut self,
        client: Arc<Client>,
        op: WorkerOp,
    ) -> anyhow::Result<OpFuture> {
        self.reject_unless_created(op)?;
        let halted = self.register_halt_waiter()?;
        self.status.expected_stop = true;
        Ok(Box::pin(graceful_shutdown(
            client,
            self.driver.clone(),
            halted,
            self.adapter_log_path.clone(),
        )))
    }

    fn build_forced_shutdown_op(&mut self, client: Arc<Client>) -> OpFuture {
        self.status.expected_stop = true;
        if !self.status.needs_teardown || self.status.process_exited {
            // Already torn down (or nothing left to tear down): stopping is idempotent.
            Box::pin(async { Ok(()) })
        } else {
            let log_path = self.adapter_log_path.clone();
            Box::pin(async move {
                teardown_vm(&client, &log_path).await;
                Ok(())
            })
        }
    }

    fn register_halt_waiter(&mut self) -> anyhow::Result<mesh::OneshotReceiver<()>> {
        let (tx, rx) = mesh::oneshot();
        if self.status.halted {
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
            WorkerOp::Shutdown { .. } | WorkerOp::PowerOff => self.on_vm_stopped(),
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

    fn on_vm_stopped(&mut self) {
        self.status.vm_created = false;
        self.status.needs_teardown = false;
        self.wait_vm = None;
        self.halt_waiters.clear();
        // Release ports after the VM has torn down and disconnected its NIC endpoints.
        self.switch_ports.clear();
    }

    fn complete_op_failure(
        &mut self,
        op_id: OpId,
        op: WorkerOp,
        rpc: Rpc<(), Result<u64, OpError>>,
        err: anyhow::Error,
    ) {
        self.on_op_failed(op);
        let hr = op_failure_hr(&err);
        let err = err.context(format!("operation {op_id} ({}) failed", op.name()));
        self.record_error(&err);
        rpc.complete(Err(OpError::new(hr, &err)));
    }

    fn on_op_failed(&mut self, op: WorkerOp) {
        if op == (WorkerOp::Shutdown { force: false }) {
            // The VM is still running; a later halt is guest-initiated again.
            self.status.expected_stop = false;
        }
    }

    fn cancel(&mut self, op_id: OpId) {
        if self.in_flight.as_ref().is_some_and(|f| f.op_id == op_id) {
            self.abort_in_flight(E_ABORT, "cancelled");
        } else if op_id > self.status.last_dequeued {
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
            self.on_op_failed(op);
            let err = anyhow::anyhow!("operation {op_id} ({}) aborted: {reason}", op.name());
            self.record_error(&err);
            rpc.complete(Err(OpError::new(hr, &err)));
        }
    }

    fn on_vm_created(&mut self) {
        self.wait_vm = Some(self.client.call().start(vmservice::Vm::WaitVm, ()));
        if let Some(com2) = self.com2.take() {
            self.com2_task = Some(self.driver.spawn(
                format!("openvmm-com2-{}", self.name_suffix),
                drain_com2_pipe_async(self.driver.clone(), com2.pipe_path, com2.log_path),
            ));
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
                if self.status.vm_created && !self.status.process_exited {
                    self.log(&format!("WaitVM terminated unexpectedly: {status:?}"));
                }
            }
        }
    }

    fn on_process_exited(&mut self) {
        self.status.process_exited = true;
        let exit_code = self
            .process_wait
            .as_ref()
            .and_then(|w| win32::try_get_exit_code(w.get().as_handle()).ok().flatten());
        let code = exit_code.map_or_else(|| "unknown".to_owned(), |c| format!("0x{c:x} ({c})"));
        self.log(&format!("openvmm.exe exited (exit code: {code})"));
        self.status.vm_created = false;
        self.status.needs_teardown = false;
        self.wait_vm = None;
        self.halt_waiters.clear();
        self.abort_in_flight(
            win32::hr_from_win32(ERROR_PROCESS_ABORTED),
            &format!("openvmm.exe exited (exit code: {code})"),
        );
        self.emit(WorkerEventKind::WorkerExited { exit_code });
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
            let _ = self
                .client
                .call()
                .timeout(Some(WORKER_EXIT_WAIT))
                .start(vmservice::Vm::TeardownVm, ())
                .await;
            self.status.needs_teardown = false;
            self.status.vm_created = false;
        }
        let _ = self
            .client
            .call()
            .timeout(Some(Duration::from_secs(2)))
            .start(vmservice::Vm::Quit, ())
            .await;
    }

    async fn cleanup(mut self) {
        self.wait_vm = None;
        let child_alive = self.child_is_alive();
        if child_alive {
            self.request_child_shutdown().await;
        }
        let process_wait = self.process_wait.take();
        let driver = self.driver.clone();
        let adapter_log_path = self.adapter_log_path.clone();
        // Every operation future (the only other owner) has been dropped.
        if let Ok(client) = Arc::try_unwrap(self.client) {
            client.shutdown().await;
        }
        if let Some(wait) = process_wait {
            if child_alive {
                wait_or_kill_process_async(&driver, wait, WORKER_EXIT_WAIT, &adapter_log_path)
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
            let _ = std::fs::remove_dir(&runtime_dir);
        }
        log_line(&self.adapter_log_path, "Destroy: worker torn down");
    }
}

fn with_op_timeout(driver: &DefaultDriver, op: WorkerOp, fut: OpFuture) -> OpFuture {
    let mut timer = PolledTimer::new(driver);
    let timeout = op.timeout();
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
    create_req: vmservice::CreateVmRequest,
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
    client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(vmservice::Vm::CreateVm, create_req)
        .await
        .map_err(|status| anyhow::anyhow!("CreateVM failed: {status:?}"))?;
    log_line(
        &log_path,
        "CreateVM succeeded; VM is initialized and ready for Start",
    );
    Ok(())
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
    let halted = match poll_halt(halted).await {
        HaltPoll::Halted => {
            teardown_vm(&client, &log_path).await;
            return Ok(());
        }
        HaltPoll::WatcherEnded => bail!("guest halt watcher ended during ACPI shutdown"),
        HaltPoll::Pending(halted) => halted,
    };

    if let Err(status) = request_acpi_shutdown(&client).await {
        if status.code == mesh_rpc::service::Code::FailedPrecondition as i32 {
            match poll_halt(halted).await {
                HaltPoll::Halted => {
                    teardown_vm(&client, &log_path).await;
                    return Ok(());
                }
                HaltPoll::WatcherEnded => {
                    bail!("guest halt watcher ended during ACPI shutdown")
                }
                HaltPoll::Pending(_) => {}
            }
        }
        bail!("ACPI ShutdownVM failed: {status:?}");
    }

    wait_for_guest_halt(&driver, halted).await?;
    teardown_vm(&client, &log_path).await;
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
) -> anyhow::Result<()> {
    let mut timer = PolledTimer::new(driver);
    let halted = std::pin::pin!(halted);
    let sleep = std::pin::pin!(timer.sleep(SHUTDOWN_WAIT_TIMEOUT));
    match futures::future::select(halted, sleep).await {
        Either::Left((Ok(()), _)) => {}
        Either::Left((Err(_), _)) => {
            bail!("guest halt watcher ended during ACPI shutdown")
        }
        Either::Right(_) => bail!("guest did not halt within ACPI shutdown timeout"),
    }
    Ok(())
}

/// Tears down the VM. A failure is logged and otherwise ignored so stopping
/// stays idempotent.
async fn teardown_vm(client: &Client, log_path: &Path) {
    // TODO: decide whether a TeardownVM failure should fail the stop
    // operation. Logging it lets the stop report success even when the VM was
    // not torn down.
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

/// Connection used for VM state queries that must not queue behind
/// long-running state operations on the worker actor, matching vmwp, which
/// serves these on threads separate from its ordered state dispatcher.
struct QueryClient {
    client: Client,
    last_error: Arc<Mutex<String>>,
    adapter_log_path: PathBuf,
}

impl QueryClient {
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
        vm_state_from_rpc_value(props.state)
    }
}

fn vm_state_from_rpc_value(value: i32) -> anyhow::Result<VmState> {
    let proto_state = vmservice::VmState::from_i32(value)
        .ok_or_else(|| anyhow::anyhow!("PropertiesVM returned unknown VM state: {value}"))?;
    Ok(VmState::from(proto_state))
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

        // TODO: log a `terminate_process` failure and bound the wait below.
        // If termination fails, this wait has no timeout and can block the
        // actor indefinitely.
        let _ = win32::terminate_process(process_wait.get().as_handle(), 1);
        let _ = process_wait.wait().await;
    }
}

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod tests;
