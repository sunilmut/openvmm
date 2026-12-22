// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Core OpenVMM worker lifecycle manager (safe, async Rust).
//!
//! Spawns a dedicated out-of-process `openvmm.exe --rpc` instance per VM and
//! drives all lifecycle operations asynchronously on a shared, ref-counted
//! `pal_async::DefaultPool` runtime ([`crate::runtime::SharedRuntimeLease`]):
//!
//! - Per-VM async actor task (`run_worker_actor`) serializes `mesh_rpc::Client`
//!   TTRPC operations (`openvmm_ttrpc_vmservice`) without holding locks across
//!   `.await` points.
//! - Async COM2 and stderr capture use `pal_async::pipe::PolledPipe` and
//!   `PolledTimer` with zero per-VM OS threads.
//! - Async child exit waiting uses `pal_async::wait::PolledWait<OwnedHandle>`
//!   and `PolledTimer` with zero sleep-polling loops.
//! - The shared `DefaultPool` thread shuts down and joins cleanly when the
//!   last `OpenVmmWorker` drops so DLL unload (`FreeLibrary`) is always safe.

use crate::config::GuestHaltCallback;
use crate::config::GuestPowerOp;
use crate::config::KvpPool;
use crate::config::SerialPipeMode;
use crate::config::WorkerConfig;
use crate::runtime::MAX_WORKER_STDERR_LOG_BYTES;
use crate::runtime::SharedRuntimeLease;
use crate::runtime::drain_com2_pipe_async;
use crate::runtime::drain_polled_pipe_to_file_bounded;
use crate::runtime::is_on_runtime_thread;
use crate::runtime::log_line;
use crate::win32;
use anyhow::Context as _;
use anyhow::bail;
use futures::StreamExt as _;
use futures::executor::block_on;
use futures::future::Either;
use mesh_rpc::Client;
use mesh_rpc::client::ClientBuilder;
use mesh_rpc::client::UnixDialier;
use openvmm_ttrpc_vmservice as vmservice;
use pal::windows::job::Job;
use pal_async::DefaultDriver;
use pal_async::pipe::PolledPipe;
use pal_async::task::Spawn as _;
use pal_async::task::Task;
use pal_async::timer::PolledTimer;
use pal_async::wait::PolledWait;
use parking_lot::Mutex;
use std::ffi::OsStr;
use std::os::windows::io::AsHandle as _;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use windows_sys::Win32::Foundation::HANDLE;

const RPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const RPC_RETRY_INTERVAL: Duration = Duration::from_millis(50);
const RPC_CALL_TIMEOUT: Duration = Duration::from_secs(60);
const SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const WORKER_EXIT_WAIT: Duration = Duration::from_secs(5);
// Win32 `SOCKADDR_UN.sun_path` is 108 bytes including the trailing NUL.
const MAX_AF_UNIX_PATH_BYTES: usize = 107;

static LAUNCH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn block_on_checked<T>(fut: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
    if is_on_runtime_thread() {
        bail!("re-entrant synchronous adapter call from the async runtime thread is not permitted");
    }
    block_on(fut)
}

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
    /// Guest-halt callback only: the guest rebooted and OpenVMM reset the VM
    /// in place; it is running again.
    GuestReset,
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
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum HeartbeatStatus {
    Disconnected,
    NoContact,
    Ok,
    LostCommunication,
}

/// Guest application health state reported by Heartbeat IC v3.1+.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum HeartbeatAppState {
    Unknown,
    Healthy,
    Critical,
}

/// Combined Heartbeat IC status snapshot.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct HeartbeatInfo {
    pub status: HeartbeatStatus,
    pub app_state: HeartbeatAppState,
}

#[derive(Debug, Copy, Clone)]
struct IcStatusSnapshot {
    heartbeat: HeartbeatInfo,
    kvp_connected: bool,
    shutdown_connected: bool,
}

#[derive(Default)]
struct IcStatusCacheInner {
    snapshot: Option<IcStatusSnapshot>,
    closed: bool,
}

/// Integration component status pushed by `openvmm.exe` through the
/// `WaitIcStatusChange` long-poll. Lets the status getters answer without a
/// blocking RPC. Empty (callers fall back to a live query) until the first
/// snapshot arrives, and permanently once closed (VM torn down or the worker
/// does not support the long-poll).
#[derive(Default)]
struct IcStatusCache {
    inner: Mutex<IcStatusCacheInner>,
}

impl IcStatusCache {
    fn snapshot(&self) -> Option<IcStatusSnapshot> {
        self.inner.lock().snapshot
    }

    fn store(&self, snapshot: IcStatusSnapshot) {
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
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct FormattedKvpIpInfo {
    pub address_family: u8,
    pub dhcp_enabled: bool,
    pub origins: Vec<u16>,
    pub ip_addresses: String,
    pub subnets: String,
    pub gateways: String,
    pub dns_servers: String,
}

enum WorkerRequest {
    Start(mesh::OneshotSender<anyhow::Result<()>>),
    Pause(mesh::OneshotSender<anyhow::Result<()>>),
    Resume(mesh::OneshotSender<anyhow::Result<()>>),
    Reset(mesh::OneshotSender<anyhow::Result<()>>),
    Save {
        destination_dir: PathBuf,
        reply: mesh::OneshotSender<anyhow::Result<()>>,
    },
    Shutdown {
        force: bool,
        reply: mesh::OneshotSender<anyhow::Result<()>>,
    },
    GuestShutdown {
        operation: GuestPowerOp,
        force: bool,
        reply: mesh::OneshotSender<anyhow::Result<()>>,
    },
    PowerOff(mesh::OneshotSender<anyhow::Result<()>>),
}

/// Manages a single out-of-process `openvmm.exe` worker via an async actor task
/// on the shared `pal_async::DefaultPool` runtime.
pub struct OpenVmmWorker {
    process_id: u32,
    process_handle: Option<OwnedHandle>,
    last_error: Arc<Mutex<String>>,
    req_tx: Option<mesh::Sender<WorkerRequest>>,
    query: QueryClient,
    ic_cache: Arc<IcStatusCache>,
    actor_task: Option<Task<()>>,
    // Declared last so `actor_task` is fully awaited and dropped before the
    // shared runtime lease releases its reference.
    _runtime: SharedRuntimeLease,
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
            let _ = std::fs::remove_file(dir.join("ram.bin"));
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
    stderr_task: Option<Task<()>>,
    switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    dir_guard: Option<RuntimeDirGuard>,
}

impl ChildInitGuard {
    fn disarm(
        mut self,
    ) -> (
        Option<PolledWait<OwnedHandle>>,
        Option<Job>,
        Option<Task<()>>,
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
            self.stderr_task.take(),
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
            self.stderr_task.take();
            // Release kernel VMSwitch DIO ports only after terminating child/job.
            self.switch_ports.clear();
            self.dir_guard.take();
        }
    }
}

impl OpenVmmWorker {
    /// Launches `openvmm.exe --rpc`, connects over `AF_UNIX` TTRPC, queries
    /// capabilities, and creates the configured VM in a paused state
    /// asynchronously on the shared `pal_async` runtime.
    pub async fn create_async(config: WorkerConfig) -> anyhow::Result<Self> {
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
        // inheritance (`NUL` stdin/stdout + redirected stderr pipe).
        let spawned = win32::spawn_worker_process(
            &config.openvmm_path,
            &[OsStr::new("--rpc"), OsStr::new(&rpc_arg)],
            &runtime_dir,
            config
                .worker_process_token
                .as_ref()
                .map(|token| token.as_handle()),
        )
        .with_context(|| format!("failed to launch '{}'", config.openvmm_path.display()))?;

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

        let stderr_pipe = PolledPipe::new(&driver, spawned.stderr_read)
            .context("failed to register async stderr pipe reader")?;
        let stderr_log = worker_log_path.clone();
        let stderr_task = driver.spawn(format!("openvmm-stderr-{log_suffix}"), async move {
            drain_polled_pipe_to_file_bounded(
                stderr_pipe,
                &stderr_log,
                MAX_WORKER_STDERR_LOG_BYTES,
                "stderr",
            )
            .await;
        });

        let mut init_guard = ChildInitGuard {
            process_wait: Some(process_wait),
            job_handle: Some(spawned.job_handle),
            stderr_task: Some(stderr_task),
            switch_ports: Vec::with_capacity(config.nics.len()),
            dir_guard: Some(dir_guard),
        };

        let client = build_rpc_client(&driver, &socket_path);

        let init_result = async {
            let wait_ref = init_guard
                .process_wait
                .as_mut()
                .context("worker process handle unavailable during initialization")?;
            let caps = race_rpc_with_child_exit(
                wait_ref,
                client
                    .call()
                    .timeout(Some(RPC_CONNECT_TIMEOUT))
                    .wait_ready(true)
                    .start(vmservice::Vm::CapabilitiesVm, ()),
                "CapabilitiesVM",
            )
            .await?;
            log_line(
                &adapter_log_path,
                &format!(
                    "CapabilitiesVM succeeded, supported_guest_os={:?}",
                    caps.supported_guest_os
                ),
            );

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

            // Create and hold the kernel VMSwitch DIO switch ports in the host
            // (`vmms.exe`, LocalSystem) process before `CreateVM`/`RestoreVM`
            // so the sandboxed `openvmm.exe` worker can connect its `DioNic` to
            // them. Stored in `init_guard.switch_ports` so any error path tears
            // down `openvmm.exe` BEFORE releasing the kernel port handles.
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

            if let Some(restore_dir) = &config.restore_from_dir {
                win32::reject_reparse_point(restore_dir)
                    .context("restoreDirectory must not be a reparse point")?;
                log_line(
                    &adapter_log_path,
                    &format!("Restoring VM paused from snapshot '{}'", restore_dir.display()),
                );
                let restore_req = config.to_restore_vm_request(
                    restore_dir,
                    &com2_pipe_path,
                    Some(&com2_sddl),
                    com1_connect,
                    com1_sddl.as_deref(),
                )?;
                let resp = race_rpc_with_child_exit(
                    wait_ref,
                    client
                        .call()
                        .timeout(Some(RPC_CALL_TIMEOUT))
                        .start(vmservice::Vm::RestoreVm, restore_req),
                    "RestoreVM",
                )
                .await?;
                log_line(
                    &adapter_log_path,
                    &format!(
                        "RestoreVM succeeded (snapshot_id={}); VM is paused and ready for Start/Restore",
                        resp.snapshot_id
                    ),
                );
            } else {
                // Back guest RAM with a sparse file inside `runtime_dir` so
                // `SaveVM` can hard-link it into a snapshot on the same volume.
                let ram_backing_path = runtime_dir.join("ram.bin");
                let create_req = config.to_create_vm_request(
                    &com2_pipe_path,
                    Some(&com2_sddl),
                    com1_connect,
                    com1_sddl.as_deref(),
                    Some(&ram_backing_path),
                )?;
                race_rpc_with_child_exit(
                    wait_ref,
                    client
                        .call()
                        .timeout(Some(RPC_CALL_TIMEOUT))
                        .start(vmservice::Vm::CreateVm, create_req),
                    "CreateVM",
                )
                .await?;
                log_line(
                    &adapter_log_path,
                    "CreateVM succeeded; VM is initialized and ready for Start",
                );
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;

        if let Err(err) = init_result {
            log_line(
                &adapter_log_path,
                &format!("Initialization failed: {err:#}"),
            );
            let child_alive = init_guard
                .process_wait
                .as_ref()
                .is_some_and(|w| matches!(win32::try_get_exit_code(w.get().as_handle()), Ok(None)));
            if child_alive {
                let _ = client
                    .call()
                    .timeout(Some(Duration::from_secs(2)))
                    .start(vmservice::Vm::Quit, ())
                    .await;
            }
            client.shutdown().await;
            let (process_wait, job_handle, stderr_task, switch_ports, runtime_dir, socket_path) =
                init_guard.disarm();
            if let Some(wait) = process_wait {
                if child_alive {
                    wait_or_kill_process_async(&driver, wait, WORKER_EXIT_WAIT, &adapter_log_path)
                        .await;
                }
            }
            drop(job_handle);
            // Release kernel switch ports only after `openvmm.exe` has exited.
            drop(switch_ports);
            if let Some(task) = stderr_task {
                finish_drain_task(&driver, task).await;
            }
            let _ = std::fs::remove_file(&socket_path);
            let _ = std::fs::remove_file(runtime_dir.join("ram.bin"));
            let _ = std::fs::remove_dir(&runtime_dir);
            return Err(err);
        }

        let com2_driver = driver.clone();
        let com2_task = driver.spawn(
            format!("openvmm-com2-{log_suffix}"),
            drain_com2_pipe_async(com2_driver, com2_pipe_path, com2_log_path),
        );

        let halt_coord = Arc::new(Mutex::new(WaitVmCoordination::default()));
        let guest_reset_task = (!config.stop_on_reset)
            .then(|| config.on_guest_halt.clone())
            .flatten()
            .map(|cb| {
                driver.spawn(
                    format!("openvmm-guestreset-{log_suffix}"),
                    watch_guest_reset(
                        build_rpc_client(&driver, &socket_path),
                        cb,
                        adapter_log_path.clone(),
                    ),
                )
            });
        let wait_vm_call = client.call().start(vmservice::Vm::WaitVm, ());
        let ic_cache = Arc::new(IcStatusCache::default());
        let ic_status_task = driver.spawn(
            format!("openvmm-icstatus-{log_suffix}"),
            watch_ic_status(
                build_rpc_client(&driver, &socket_path),
                Arc::clone(&ic_cache),
                adapter_log_path.clone(),
            ),
        );
        let wait_vm_task = driver.spawn(
            format!("openvmm-waitvm-{log_suffix}"),
            watch_guest_halt(
                wait_vm_call,
                Arc::clone(&halt_coord),
                config.on_guest_halt,
                adapter_log_path.clone(),
            ),
        );

        let (process_wait, job_handle, stderr_task, switch_ports, runtime_dir, socket_path) =
            init_guard.disarm();
        let last_error = Arc::new(Mutex::new(String::new()));
        let (req_tx, req_rx) = mesh::channel();
        let vm_alive = Arc::new(AtomicBool::new(true));
        let query = QueryClient {
            client: build_rpc_client(&driver, &socket_path),
            vm_alive: Arc::clone(&vm_alive),
            last_error: Arc::clone(&last_error),
            adapter_log_path: adapter_log_path.clone(),
        };

        let actor_driver = driver.clone();
        let actor_last_error = Arc::clone(&last_error);
        let actor_task = driver.spawn(
            format!("openvmm-worker-{log_suffix}"),
            run_worker_actor(WorkerActorState {
                driver: actor_driver,
                client,
                process_wait,
                _job_handle: job_handle,
                switch_ports,
                vm_created: true,
                vm_alive: Arc::clone(&vm_alive),
                vm_sid,
                com2_task: Some(com2_task),
                stderr_task,
                wait_vm_task: Some(wait_vm_task),
                guest_reset_task,
                ic_status_task: Some(ic_status_task),
                ic_cache: Arc::clone(&ic_cache),
                halt_coord,
                last_error: actor_last_error,
                adapter_log_path,
                socket_path,
                runtime_dir: Some(runtime_dir),
                req_rx,
            }),
        );

        Ok(Self {
            process_id,
            process_handle: Some(process_handle),
            last_error,
            req_tx: Some(req_tx),
            query,
            ic_cache,
            actor_task: Some(actor_task),
            _runtime: runtime,
        })
    }

    /// Synchronous FFI wrapper around [`Self::create_async`].
    pub fn create(config: WorkerConfig) -> anyhow::Result<Self> {
        block_on_checked(Self::create_async(config))
    }

    #[cfg(test)]
    pub(crate) fn from_test_connection(
        process_id: u32,
        client: Client,
        runtime: SharedRuntimeLease,
        socket_path: PathBuf,
        adapter_log_path: PathBuf,
        on_guest_halt: Option<GuestHaltCallback>,
    ) -> Self {
        let driver = runtime.driver();
        let last_error = Arc::new(Mutex::new(String::new()));
        let (req_tx, req_rx) = mesh::channel();
        let halt_coord = Arc::new(Mutex::new(WaitVmCoordination::default()));
        let wait_vm_task = on_guest_halt.map(|cb| {
            let wait_vm_call = client.call().start(vmservice::Vm::WaitVm, ());
            driver.spawn(
                "openvmm-waitvm-test",
                watch_guest_halt(
                    wait_vm_call,
                    Arc::clone(&halt_coord),
                    Some(cb),
                    adapter_log_path.clone(),
                ),
            )
        });
        let vm_alive = Arc::new(AtomicBool::new(true));
        let query = QueryClient {
            client: build_rpc_client(&driver, &socket_path),
            vm_alive: Arc::clone(&vm_alive),
            last_error: Arc::clone(&last_error),
            adapter_log_path: adapter_log_path.clone(),
        };
        let actor_driver = driver.clone();
        let actor_last_error = Arc::clone(&last_error);
        let ic_cache = Arc::new(IcStatusCache::default());
        let actor_task = driver.spawn(
            "openvmm-worker-test",
            run_worker_actor(WorkerActorState {
                driver: actor_driver,
                client,
                process_wait: None,
                _job_handle: None,
                switch_ports: Vec::new(),
                vm_created: true,
                vm_alive: Arc::clone(&vm_alive),
                vm_sid: None,
                com2_task: None,
                stderr_task: None,
                wait_vm_task,
                guest_reset_task: None,
                ic_status_task: None,
                ic_cache: Arc::clone(&ic_cache),
                halt_coord,
                last_error: actor_last_error,
                adapter_log_path,
                socket_path,
                runtime_dir: None,
                req_rx,
            }),
        );

        Self {
            process_id,
            process_handle: None,
            last_error,
            req_tx: Some(req_tx),
            query,
            ic_cache,
            actor_task: Some(actor_task),
            _runtime: runtime,
        }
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
    /// process without acquiring any RPC locks.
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

    /// Starts (or resumes from initial paused state) the OpenVMM VM via `ResumeVM`.
    pub async fn start_async(&self) -> anyhow::Result<()> {
        self.send_request(WorkerRequest::Start).await
    }

    /// Synchronous FFI wrapper around [`Self::start_async`].
    pub fn start(&self) -> anyhow::Result<()> {
        block_on_checked(self.start_async())
    }

    /// Pauses the running OpenVMM VM via `PauseVM`.
    pub async fn pause_async(&self) -> anyhow::Result<()> {
        self.send_request(WorkerRequest::Pause).await
    }

    /// Synchronous FFI wrapper around [`Self::pause_async`].
    pub fn pause(&self) -> anyhow::Result<()> {
        block_on_checked(self.pause_async())
    }

    /// Resumes the paused OpenVMM VM via `ResumeVM`.
    pub async fn resume_async(&self) -> anyhow::Result<()> {
        self.send_request(WorkerRequest::Resume).await
    }

    /// Synchronous FFI wrapper around [`Self::resume_async`].
    pub fn resume(&self) -> anyhow::Result<()> {
        block_on_checked(self.resume_async())
    }

    /// Performs an in-place hard reset of the VM via `ResetVM`.
    pub async fn reset_async(&self) -> anyhow::Result<()> {
        self.send_request(WorkerRequest::Reset).await
    }

    /// Synchronous FFI wrapper around [`Self::reset_async`].
    pub fn reset(&self) -> anyhow::Result<()> {
        block_on_checked(self.reset_async())
    }

    /// Captures guest memory and device state to `destination_dir` (`SaveVM`)
    /// and tears down the VM so the snapshot is cleanly persisted.
    pub async fn save_async(&self, destination_dir: PathBuf) -> anyhow::Result<()> {
        self.send_request(|reply| WorkerRequest::Save {
            destination_dir,
            reply,
        })
        .await
    }

    /// Synchronous FFI wrapper around [`Self::save_async`].
    pub fn save(&self, destination_dir: PathBuf) -> anyhow::Result<()> {
        block_on_checked(self.save_async(destination_dir))
    }

    /// Queries the live Hyper-V Heartbeat IC status via `GetHeartbeatStatus`.
    pub async fn get_heartbeat_status_async(&self) -> anyhow::Result<HeartbeatInfo> {
        self.query
            .record_error(self.query.handle_get_heartbeat_status().await)
    }

    /// Synchronous FFI wrapper around [`Self::get_heartbeat_status_async`].
    pub fn get_heartbeat_status(&self) -> anyhow::Result<HeartbeatInfo> {
        if let Some(snapshot) = self.ic_cache.snapshot() {
            return Ok(snapshot.heartbeat);
        }
        block_on_checked(self.get_heartbeat_status_async())
    }

    /// Queries whether the guest Hyper-V KVP IC is connected via `GetKvpStatus`.
    pub async fn get_kvp_status_async(&self) -> anyhow::Result<bool> {
        self.query
            .record_error(self.query.handle_get_kvp_status().await)
    }

    /// Synchronous FFI wrapper around [`Self::get_kvp_status_async`].
    pub fn get_kvp_status(&self) -> anyhow::Result<bool> {
        if let Some(snapshot) = self.ic_cache.snapshot() {
            return Ok(snapshot.kvp_connected);
        }
        block_on_checked(self.get_kvp_status_async())
    }

    /// Queries whether the guest Hyper-V Shutdown IC is connected via
    /// `GetShutdownIcStatus`.
    pub async fn get_shutdown_ic_status_async(&self) -> anyhow::Result<bool> {
        self.query
            .record_error(self.query.handle_get_shutdown_ic_status().await)
    }

    /// Synchronous FFI wrapper around [`Self::get_shutdown_ic_status_async`].
    pub fn get_shutdown_ic_status(&self) -> anyhow::Result<bool> {
        if let Some(snapshot) = self.ic_cache.snapshot() {
            return Ok(snapshot.shutdown_connected);
        }
        block_on_checked(self.get_shutdown_ic_status_async())
    }

    /// Enumerates a single guest KVP entry at `(pool, index)`.
    pub async fn kvp_enumerate_async(
        &self,
        pool: KvpPool,
        index: u32,
    ) -> anyhow::Result<Option<(String, String)>> {
        self.query
            .record_error(self.query.handle_kvp_enumerate(pool, index).await)
    }

    /// Synchronous FFI wrapper around [`Self::kvp_enumerate_async`].
    pub fn kvp_enumerate(
        &self,
        pool: KvpPool,
        index: u32,
    ) -> anyhow::Result<Option<(String, String)>> {
        block_on_checked(self.kvp_enumerate_async(pool, index))
    }

    /// Sets a string key/value pair in a guest KVP pool.
    pub async fn kvp_set_async(
        &self,
        pool: KvpPool,
        key: String,
        value: String,
    ) -> anyhow::Result<()> {
        self.query
            .record_error(self.query.handle_kvp_set(pool, key, value).await)
    }

    /// Synchronous FFI wrapper around [`Self::kvp_set_async`].
    pub fn kvp_set(&self, pool: KvpPool, key: String, value: String) -> anyhow::Result<()> {
        block_on_checked(self.kvp_set_async(pool, key, value))
    }

    /// Deletes a key from a guest KVP pool.
    pub async fn kvp_delete_async(&self, pool: KvpPool, key: String) -> anyhow::Result<()> {
        self.query
            .record_error(self.query.handle_kvp_delete(pool, key).await)
    }

    /// Synchronous FFI wrapper around [`Self::kvp_delete_async`].
    pub fn kvp_delete(&self, pool: KvpPool, key: String) -> anyhow::Result<()> {
        block_on_checked(self.kvp_delete_async(pool, key))
    }

    /// Queries guest network adapter IP configuration via KVP IC v5.
    pub async fn kvp_get_ip_info_async(
        &self,
        mac_address: String,
    ) -> anyhow::Result<FormattedKvpIpInfo> {
        self.query
            .record_error(self.query.handle_kvp_get_ip_info(mac_address).await)
    }

    /// Synchronous FFI wrapper around [`Self::kvp_get_ip_info_async`].
    pub fn kvp_get_ip_info(&self, mac_address: String) -> anyhow::Result<FormattedKvpIpInfo> {
        block_on_checked(self.kvp_get_ip_info_async(mac_address))
    }

    /// Configures guest network adapter IP settings via KVP IC v5.
    pub async fn kvp_set_ip_info_async(
        &self,
        adapter_id: String,
        info: FormattedKvpIpInfo,
    ) -> anyhow::Result<()> {
        self.query
            .record_error(self.query.handle_kvp_set_ip_info(adapter_id, info).await)
    }

    /// Synchronous FFI wrapper around [`Self::kvp_set_ip_info_async`].
    pub fn kvp_set_ip_info(
        &self,
        adapter_id: String,
        info: FormattedKvpIpInfo,
    ) -> anyhow::Result<()> {
        block_on_checked(self.kvp_set_ip_info_async(adapter_id, info))
    }

    /// Requests cooperative guest ACPI shutdown and waits for guest halt via
    /// `WaitVM` before tearing down the VM when `force` is `false`, or tears
    /// down immediately when `force` is `true`.
    ///
    /// When `force` is `false`, rejection or timeout returns an error without
    /// forcing teardown so the caller can decide whether to escalate.
    pub async fn shutdown_async(&self, force: bool) -> anyhow::Result<()> {
        self.send_request(|reply| WorkerRequest::Shutdown { force, reply })
            .await
    }

    /// Synchronous FFI wrapper around [`Self::shutdown_async`].
    pub fn shutdown(&self, force: bool) -> anyhow::Result<()> {
        block_on_checked(self.shutdown_async(force))
    }

    /// Invokes the Hyper-V Shutdown Integration Component (`MECHANISM_HYPERV_IC`)
    /// for cooperative guest power-off, reboot, or hibernate without tearing down
    /// the worker. Returns once the guest IC acknowledges the request.
    pub async fn guest_shutdown_async(
        &self,
        operation: GuestPowerOp,
        force: bool,
    ) -> anyhow::Result<()> {
        self.send_request(|reply| WorkerRequest::GuestShutdown {
            operation,
            force,
            reply,
        })
        .await
    }

    /// Synchronous FFI wrapper around [`Self::guest_shutdown_async`].
    pub fn guest_shutdown(&self, operation: GuestPowerOp, force: bool) -> anyhow::Result<()> {
        block_on_checked(self.guest_shutdown_async(operation, force))
    }

    /// Tears down the guest VM via `TeardownVM` while leaving `openvmm.exe`
    /// alive until [`Drop`] sends `Quit`.
    pub async fn power_off_async(&self) -> anyhow::Result<()> {
        self.send_request(WorkerRequest::PowerOff).await
    }

    /// Synchronous FFI wrapper around [`Self::power_off_async`].
    pub fn power_off(&self) -> anyhow::Result<()> {
        block_on_checked(self.power_off_async())
    }

    /// Queries the current VM state via `PropertiesVM`.
    pub async fn query_state_async(&self) -> anyhow::Result<VmState> {
        self.query.record_error(
            self.query
                .handle_query_state(self.process_handle.as_ref())
                .await,
        )
    }

    /// Synchronous FFI wrapper around [`Self::query_state_async`].
    pub fn query_state(&self) -> anyhow::Result<VmState> {
        block_on_checked(self.query_state_async())
    }

    /// Returns a copy of the most recent error message recorded on this worker.
    pub fn last_error(&self) -> String {
        self.last_error.lock().clone()
    }

    async fn send_request<T, F>(&self, make_req: F) -> anyhow::Result<T>
    where
        T: 'static + Send,
        F: FnOnce(mesh::OneshotSender<anyhow::Result<T>>) -> WorkerRequest,
    {
        let tx = self
            .req_tx
            .as_ref()
            .context("OpenVMM worker actor is shutting down")?;
        let (reply_tx, reply_rx) = mesh::oneshot();
        tx.send(make_req(reply_tx));
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("OpenVMM worker actor dropped request"))?
    }
}

impl Drop for OpenVmmWorker {
    fn drop(&mut self) {
        // Close the request channel to signal the actor task to run its async
        // TeardownVM/Quit/PolledWait/COM2 cleanup, then await completion
        // before `_runtime` drops its shared pool lease.
        self.req_tx.take();
        if let Some(task) = self.actor_task.take() {
            if is_on_runtime_thread() {
                // Defensive guard: awaiting on the single DefaultPool thread
                // would deadlock. Detach so the actor still finishes cleanup.
                tracing::error!(
                    target: "openvmm_vmms_adapter",
                    "OpenVmmWorker dropped synchronously on the adapter runtime thread; detaching cleanup task"
                );
                task.detach();
            } else {
                block_on(task);
            }
        }
    }
}

enum WaitVmOutcome {
    Halted,
    Failed(String),
}

#[derive(Default)]
struct WaitVmCoordination {
    outcome: Option<WaitVmOutcome>,
    expected_shutdown: bool,
    shutdown_waiter: Option<mesh::OneshotSender<anyhow::Result<()>>>,
}

async fn watch_guest_halt(
    wait_vm_call: mesh_rpc::client::Call<()>,
    coord: Arc<Mutex<WaitVmCoordination>>,
    on_guest_halt: Option<GuestHaltCallback>,
    log_path: PathBuf,
) {
    match wait_vm_call.await {
        Ok(()) => {
            let (notify_host, shutdown_waiter) = {
                let mut guard = coord.lock();
                guard.outcome = Some(WaitVmOutcome::Halted);
                (!guard.expected_shutdown, guard.shutdown_waiter.take())
            };
            if let Some(waiter) = shutdown_waiter {
                waiter.send(Ok(()));
            }
            if notify_host {
                log_line(
                    &log_path,
                    "Guest halted (WaitVM completed); notifying host callback",
                );
                if let Some(cb) = on_guest_halt {
                    cb(VmState::Halted);
                }
            }
        }
        Err(status) => {
            let err_msg = format!("WaitVM terminated unexpectedly: {status:?}");
            let shutdown_waiter = {
                let mut guard = coord.lock();
                guard.outcome = Some(WaitVmOutcome::Failed(err_msg.clone()));
                guard.shutdown_waiter.take()
            };
            if let Some(waiter) = shutdown_waiter {
                waiter.send(Err(anyhow::anyhow!(err_msg)));
            }
        }
    }
}

/// Reports each in-place guest reset (guest reboot) to the host via
/// `on_guest_halt(VmState::GuestReset)` so it can mirror vmwp's guest-reset
/// state transitions. Exits when the VM is torn down or the RPC is
/// unsupported.
async fn watch_guest_reset(client: Client, on_guest_halt: GuestHaltCallback, log_path: PathBuf) {
    let mut seen_count = 0;
    loop {
        let res = client
            .call()
            .start(
                vmservice::Vm::WaitGuestReset,
                vmservice::WaitGuestResetRequest { seen_count },
            )
            .await;
        match res {
            Ok(resp) if resp.reset_count > seen_count => {
                seen_count = resp.reset_count;
                log_line(
                    &log_path,
                    &format!("Guest reset in place (count={seen_count}); notifying host callback"),
                );
                on_guest_halt(VmState::GuestReset);
            }
            Ok(_) => {}
            Err(status) => {
                log_line(
                    &log_path,
                    &format!("Guest reset watcher exiting: {status:?}"),
                );
                break;
            }
        }
    }
    client.shutdown().await;
}

/// Keeps `cache` in sync with the worker's integration component status via
/// the `WaitIcStatusChange` long-poll. Closes the cache and exits when the VM
/// is torn down or the worker does not support the RPC, so getters fall back
/// to live queries.
async fn watch_ic_status(client: Client, cache: Arc<IcStatusCache>, log_path: PathBuf) {
    let mut seen_generation = 0;
    loop {
        let res = client
            .call()
            .start(
                vmservice::Vm::WaitIcStatusChange,
                vmservice::WaitIcStatusChangeRequest { seen_generation },
            )
            .await;
        match res {
            Ok(resp) => {
                seen_generation = resp.generation;
                cache.store(IcStatusSnapshot {
                    heartbeat: heartbeat_from_proto(&resp.heartbeat.unwrap_or_default()),
                    kvp_connected: resp.kvp_connected,
                    shutdown_connected: resp.shutdown_connected,
                });
            }
            Err(status) => {
                log_line(&log_path, &format!("IC status watcher exiting: {status:?}"));
                cache.close();
                break;
            }
        }
    }
    client.shutdown().await;
}

struct WorkerActorState {
    driver: DefaultDriver,
    client: Client,
    process_wait: Option<PolledWait<OwnedHandle>>,
    _job_handle: Option<Job>,
    switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    vm_created: bool,
    /// Shared with [`QueryClient`]; cleared when the VM is torn down.
    vm_alive: Arc<AtomicBool>,
    vm_sid: Option<String>,
    com2_task: Option<Task<()>>,
    stderr_task: Option<Task<()>>,
    wait_vm_task: Option<Task<()>>,
    /// Watches for in-place guest resets and reports them via the guest-halt
    /// callback as [`VmState::GuestReset`].
    guest_reset_task: Option<Task<()>>,
    /// Long-polls `WaitIcStatusChange` to keep `ic_cache` current.
    ic_status_task: Option<Task<()>>,
    ic_cache: Arc<IcStatusCache>,
    halt_coord: Arc<Mutex<WaitVmCoordination>>,
    last_error: Arc<Mutex<String>>,
    adapter_log_path: PathBuf,
    socket_path: PathBuf,
    runtime_dir: Option<PathBuf>,
    req_rx: mesh::Receiver<WorkerRequest>,
}

impl WorkerActorState {
    fn log(&self, line: &str) {
        log_line(&self.adapter_log_path, line);
    }

    fn ensure_vm_created(&self, op_name: &str) -> anyhow::Result<()> {
        if !self.vm_created {
            bail!("{op_name} rejected: VM has already been torn down");
        }
        Ok(())
    }

    fn record_result<T>(&self, res: anyhow::Result<T>) -> anyhow::Result<T> {
        match &res {
            Ok(_) => self.last_error.lock().clear(),
            Err(err) => {
                let msg = format!("{err:#}");
                self.log(&format!("Error: {msg}"));
                *self.last_error.lock() = msg;
            }
        }
        res
    }

    async fn call_empty<F>(&self, rpc_fn: F, name: &str) -> anyhow::Result<()>
    where
        F: FnOnce((), mesh::OneshotSender<Result<(), mesh_rpc::service::Status>>) -> vmservice::Vm,
    {
        self.ensure_vm_created(name)?;
        self.client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(rpc_fn, ())
            .await
            .map_err(|status| anyhow::anyhow!("{name} failed: {status:?}"))
    }

    async fn teardown_vm(&mut self) {
        // Status getters must stop answering from the cache once the VM is
        // gone; they fall back to the actor, which rejects post-teardown.
        self.ic_cache.close();
        if self.vm_created {
            let res = self
                .client
                .call()
                .timeout(Some(RPC_CALL_TIMEOUT))
                .start(vmservice::Vm::TeardownVm, ())
                .await;
            if let Err(status) = res {
                self.log(&format!(
                    "Warning: TeardownVM returned {status:?}; proceeding with shutdown"
                ));
            }
            self.vm_created = false;
            self.vm_alive.store(false, Ordering::Release);
        }
        // Release kernel VMSwitch DIO port handles once the VM has torn down
        // and disconnected its NIC endpoints.
        self.switch_ports.clear();
    }

    async fn handle_shutdown(&mut self, force: bool) -> anyhow::Result<()> {
        self.log(&format!("Shutdown(force={force})"));
        if !force {
            self.ensure_vm_created("Shutdown")?;
            let req = vmservice::ShutdownVmRequest {
                mechanism: vmservice::shutdown_vm_request::Mechanism::Acpi as i32,
                force: false,
                operation: vmservice::shutdown_vm_request::Operation::PowerOff as i32,
            };

            let halt_waiter = if self.wait_vm_task.is_some() {
                let mut coord = self.halt_coord.lock();
                coord.expected_shutdown = true;
                match &coord.outcome {
                    Some(WaitVmOutcome::Halted) => None,
                    Some(WaitVmOutcome::Failed(msg)) => {
                        let msg = msg.clone();
                        coord.expected_shutdown = false;
                        bail!("{msg}");
                    }
                    None => {
                        let (tx, rx) = mesh::oneshot();
                        coord.shutdown_waiter = Some(tx);
                        Some(rx)
                    }
                }
            } else {
                None
            };

            let shutdown_res = self
                .client
                .call()
                .timeout(Some(RPC_CALL_TIMEOUT))
                .start(vmservice::Vm::ShutdownVm, req)
                .await;
            if let Err(status) = shutdown_res {
                let mut coord = self.halt_coord.lock();
                coord.expected_shutdown = false;
                coord.shutdown_waiter.take();
                bail!("ACPI ShutdownVM failed: {status:?}");
            }

            if let Some(rx) = halt_waiter {
                let mut timer = PolledTimer::new(&self.driver);
                let wait_outcome = {
                    let rx_fut = std::pin::pin!(rx);
                    let timeout_fut = std::pin::pin!(timer.sleep(SHUTDOWN_WAIT_TIMEOUT));
                    match futures::future::select(rx_fut, timeout_fut).await {
                        Either::Left((res, _)) => Some(res),
                        Either::Right(_) => None,
                    }
                };
                match wait_outcome {
                    Some(Ok(Ok(()))) => {}
                    Some(Ok(Err(err))) => {
                        let mut coord = self.halt_coord.lock();
                        coord.expected_shutdown = false;
                        coord.shutdown_waiter.take();
                        return Err(err);
                    }
                    Some(Err(_)) => {
                        let mut coord = self.halt_coord.lock();
                        coord.expected_shutdown = false;
                        coord.shutdown_waiter.take();
                        bail!("guest halt watcher exited unexpectedly during ACPI shutdown");
                    }
                    None => {
                        let mut coord = self.halt_coord.lock();
                        coord.expected_shutdown = false;
                        coord.shutdown_waiter.take();
                        bail!("guest did not halt within ACPI shutdown timeout");
                    }
                }
            } else if self.wait_vm_task.is_none() {
                self.client
                    .call()
                    .timeout(Some(SHUTDOWN_WAIT_TIMEOUT))
                    .start(vmservice::Vm::WaitVm, ())
                    .await
                    .map_err(|status| {
                        anyhow::anyhow!(
                            "guest did not halt within ACPI shutdown timeout: {status:?}"
                        )
                    })?;
            }
        }
        self.halt_coord.lock().expected_shutdown = true;
        self.log("PowerOff -> TeardownVM");
        self.teardown_vm().await;
        self.log("PowerOff (TeardownVM) completed");
        Ok(())
    }

    async fn handle_guest_shutdown(
        &mut self,
        operation: GuestPowerOp,
        force: bool,
    ) -> anyhow::Result<()> {
        self.ensure_vm_created("GuestShutdown")?;
        self.log(&format!(
            "GuestShutdown(op={operation:?}, force={force}) -> ShutdownVM(HypervIc)"
        ));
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
        self.client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(vmservice::Vm::ShutdownVm, req)
            .await
            .map_err(|status| {
                anyhow::anyhow!("Hyper-V IC ShutdownVM({operation:?}) failed: {status:?}")
            })
    }

    async fn handle_save(&mut self, destination_dir: PathBuf) -> anyhow::Result<()> {
        self.ensure_vm_created("Save")?;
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
        win32::create_protected_directory(&staging_parent, self.vm_sid.as_deref()).with_context(
            || {
                format!(
                    "failed to create protected save staging directory '{}'",
                    staging_parent.display()
                )
            },
        )?;

        let staging_snap = staging_parent.join("snap");
        let staging_snap_str = staging_snap
            .to_str()
            .context("save staging path is not valid UTF-8")?
            .to_owned();

        self.log(&format!(
            "Save -> SaveVM(staging='{}', final='{}')",
            staging_snap.display(),
            destination_dir.display()
        ));

        let save_res = self
            .client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(
                vmservice::Vm::SaveVm,
                vmservice::SaveVmRequest {
                    destination_dir: staging_snap_str,
                },
            )
            .await
            .map_err(|status| anyhow::anyhow!("SaveVM failed: {status:?}"));

        let resp = match save_res {
            Ok(resp) => resp,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&staging_parent);
                return Err(err);
            }
        };

        self.log(&format!(
            "SaveVM succeeded (snapshot_id={}); tearing down VM and committing snapshot",
            resp.snapshot_id
        ));

        // Tear down the VM so any prior `destination_dir\memory.bin` mapping
        // (when re-saving a restored VM) is released before swapping in the new
        // snapshot.
        self.halt_coord.lock().expected_shutdown = true;
        self.teardown_vm().await;

        if destination_dir.exists() {
            if let Err(err) = std::fs::remove_dir_all(&destination_dir) {
                let _ = std::fs::remove_dir_all(&staging_parent);
                return Err(err).with_context(|| {
                    format!(
                        "failed to remove prior snapshot directory '{}'",
                        destination_dir.display()
                    )
                });
            }
        }
        if let Err(err) = std::fs::rename(&staging_snap, &destination_dir) {
            let _ = std::fs::remove_dir_all(&staging_parent);
            return Err(err).with_context(|| {
                format!(
                    "failed to move snapshot '{}' into '{}'",
                    staging_snap.display(),
                    destination_dir.display()
                )
            });
        }
        let _ = std::fs::remove_dir(&staging_parent);
        self.log(&format!(
            "Save committed cleanly to '{}'",
            destination_dir.display()
        ));
        Ok(())
    }
}

/// Connection used for queries (VM state, IC status, KVP) that must not queue
/// behind long-running state operations on the worker actor, matching vmwp,
/// which serves these on threads separate from its ordered state dispatcher.
struct QueryClient {
    client: Client,
    vm_alive: Arc<AtomicBool>,
    last_error: Arc<Mutex<String>>,
    adapter_log_path: PathBuf,
}

impl QueryClient {
    fn ensure_vm_created(&self, op_name: &str) -> anyhow::Result<()> {
        if !self.vm_alive.load(Ordering::Acquire) {
            bail!("{op_name} rejected: VM has already been torn down");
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

    async fn handle_get_heartbeat_status(&self) -> anyhow::Result<HeartbeatInfo> {
        self.ensure_vm_created("GetHeartbeatStatus")?;
        let resp = self
            .client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(vmservice::Vm::GetHeartbeatStatus, ())
            .await
            .map_err(|status| anyhow::anyhow!("GetHeartbeatStatus failed: {status:?}"))?;
        Ok(heartbeat_from_proto(&resp))
    }

    async fn handle_get_kvp_status(&self) -> anyhow::Result<bool> {
        self.ensure_vm_created("GetKvpStatus")?;
        let resp = self
            .client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(vmservice::Vm::GetKvpStatus, ())
            .await
            .map_err(|status| anyhow::anyhow!("GetKvpStatus failed: {status:?}"))?;
        Ok(resp.connected)
    }

    async fn handle_get_shutdown_ic_status(&self) -> anyhow::Result<bool> {
        self.ensure_vm_created("GetShutdownIcStatus")?;
        let resp = self
            .client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(vmservice::Vm::GetShutdownIcStatus, ())
            .await
            .map_err(|status| anyhow::anyhow!("GetShutdownIcStatus failed: {status:?}"))?;
        Ok(resp.connected)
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

async fn run_worker_actor(mut state: WorkerActorState) {
    while let Some(req) = state.req_rx.next().await {
        match req {
            WorkerRequest::Start(reply) => {
                state.log("Start -> ResumeVM");
                let res = state.call_empty(vmservice::Vm::ResumeVm, "ResumeVM").await;
                reply.send(state.record_result(res));
            }
            WorkerRequest::Pause(reply) => {
                state.log("Pause -> PauseVM");
                let res = state.call_empty(vmservice::Vm::PauseVm, "PauseVM").await;
                reply.send(state.record_result(res));
            }
            WorkerRequest::Resume(reply) => {
                state.log("Resume -> ResumeVM");
                let res = state.call_empty(vmservice::Vm::ResumeVm, "ResumeVM").await;
                reply.send(state.record_result(res));
            }
            WorkerRequest::Reset(reply) => {
                state.log("Reset -> ResetVM");
                let res = state.call_empty(vmservice::Vm::ResetVm, "ResetVM").await;
                reply.send(state.record_result(res));
            }
            WorkerRequest::Save {
                destination_dir,
                reply,
            } => {
                let res = state.handle_save(destination_dir).await;
                reply.send(state.record_result(res));
            }
            WorkerRequest::Shutdown { force, reply } => {
                let res = state.handle_shutdown(force).await;
                reply.send(state.record_result(res));
            }
            WorkerRequest::GuestShutdown {
                operation,
                force,
                reply,
            } => {
                let res = state.handle_guest_shutdown(operation, force).await;
                reply.send(state.record_result(res));
            }
            WorkerRequest::PowerOff(reply) => {
                state.halt_coord.lock().expected_shutdown = true;
                state.log("PowerOff -> TeardownVM");
                state.teardown_vm().await;
                state.log("PowerOff (TeardownVM) completed");
                reply.send(state.record_result(Ok(())));
            }
        }
    }

    // Channel closed (`OpenVmmWorker::drop`): mark expected shutdown and cancel
    // the guest-halt watcher first so the host callback can never run after
    // `destroy_worker` returns.
    state.halt_coord.lock().expected_shutdown = true;
    if let Some(wait_vm_task) = state.wait_vm_task.take() {
        wait_vm_task.cancel().await;
    }
    if let Some(guest_reset_task) = state.guest_reset_task.take() {
        guest_reset_task.cancel().await;
    }
    state.ic_cache.close();
    if let Some(ic_status_task) = state.ic_status_task.take() {
        ic_status_task.cancel().await;
    }

    let child_alive = state
        .process_wait
        .as_ref()
        .is_none_or(|w| matches!(win32::try_get_exit_code(w.get().as_handle()), Ok(None)));
    if child_alive {
        if state.vm_created {
            let _ = state
                .client
                .call()
                .timeout(Some(WORKER_EXIT_WAIT))
                .start(vmservice::Vm::TeardownVm, ())
                .await;
            state.vm_created = false;
            state.vm_alive.store(false, Ordering::Release);
        }
        let _ = state
            .client
            .call()
            .timeout(Some(Duration::from_secs(2)))
            .start(vmservice::Vm::Quit, ())
            .await;
    }
    state.client.shutdown().await;

    if let Some(wait) = state.process_wait.take() {
        if child_alive {
            wait_or_kill_process_async(
                &state.driver,
                wait,
                WORKER_EXIT_WAIT,
                &state.adapter_log_path,
            )
            .await;
        }
    }
    state._job_handle.take();
    state.switch_ports.clear();

    if let Some(stderr_task) = state.stderr_task.take() {
        finish_drain_task(&state.driver, stderr_task).await;
    }

    if let Some(com2_task) = state.com2_task.take() {
        com2_task.cancel().await;
    }

    let _ = std::fs::remove_file(&state.socket_path);
    if let Some(runtime_dir) = state.runtime_dir.take() {
        let _ = std::fs::remove_file(runtime_dir.join("ram.bin"));
        let _ = std::fs::remove_dir(&runtime_dir);
    }
}

fn build_rpc_client(driver: &DefaultDriver, socket_path: &Path) -> Client {
    ClientBuilder::new()
        .retry_timeout(RPC_RETRY_INTERVAL)
        .build(driver, UnixDialier::new(driver.clone(), socket_path))
}

async fn finish_drain_task(driver: &DefaultDriver, mut task: Task<()>) {
    let mut timer = PolledTimer::new(driver);
    let timed_out = {
        let task_fut = std::pin::pin!(&mut task);
        let timeout_fut = std::pin::pin!(timer.sleep(Duration::from_secs(1)));
        matches!(
            futures::future::select(task_fut, timeout_fut).await,
            Either::Right(_)
        )
    };
    if timed_out {
        task.cancel().await;
    }
}

async fn race_rpc_with_child_exit<T, F>(
    process_wait: &mut PolledWait<OwnedHandle>,
    rpc_fut: F,
    rpc_name: &str,
) -> anyhow::Result<T>
where
    F: Future<Output = Result<T, mesh_rpc::service::Status>>,
{
    let outcome = {
        let rpc_fut = std::pin::pin!(rpc_fut);
        let exit_fut = std::pin::pin!(process_wait.wait());
        match futures::future::select(rpc_fut, exit_fut).await {
            Either::Left((res, _)) => Either::Left(res),
            Either::Right((exit_res, _)) => Either::Right(exit_res),
        }
    };
    match outcome {
        Either::Left(res) => res.map_err(|status| anyhow::anyhow!("{rpc_name} failed: {status:?}")),
        Either::Right(exit_res) => match exit_res {
            Ok(()) => {
                let code = win32::try_get_exit_code(process_wait.get().as_handle())
                    .ok()
                    .flatten()
                    .map_or_else(|| "unknown".to_owned(), |c| format!("0x{c:x} ({c})"));
                bail!(
                    "openvmm.exe exited prematurely (exit code: {code}) while waiting for {rpc_name}"
                )
            }
            Err(err) => bail!("failed while monitoring openvmm.exe during {rpc_name}: {err}"),
        },
    }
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
        server_task: Option<Task<()>>,
        handler_task: Option<Task<()>>,
        server_driver: Option<DefaultDriver>,
        server_pool: Option<JoinHandle<()>>,
        _tempdir: tempfile::TempDir,
    }

    impl MockServerHarness {
        pub(crate) fn start(process_id: u32, accept_acpi_shutdown: bool) -> Self {
            Self::start_with_options(process_id, accept_acpi_shutdown, None)
        }

        pub(crate) fn start_with_options(
            process_id: u32,
            accept_acpi_shutdown: bool,
            on_guest_halt: Option<GuestHaltCallback>,
        ) -> Self {
            let tempdir = tempfile::tempdir().expect("tempdir");
            let sock_path = tempdir.path().join("mock-worker.sock");
            let log_path = tempdir.path().join("adapter-mock.log");
            let listener = UnixListener::bind(&sock_path).expect("bind mock unix socket");

            let (server_pool, server_driver) = DefaultPool::spawn_on_thread("mock-server-pool");
            let mut server = mesh_rpc::Server::new();
            let mut service_recv = server.add_service::<vmservice::Vm>();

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

            let handler_task = server_driver.spawn("mock-handler", async move {
                let mut state = vmservice::VmState::Paused;
                while let Some((_ctx, req)) = service_recv.next().await {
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
                            resp.send(Ok(()));
                        }
                        vmservice::Vm::TeardownVm((), resp) => {
                            tc.fetch_add(1, Ordering::SeqCst);
                            state = vmservice::VmState::Uninitialized;
                            resp.send(Ok(()));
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
                process_id,
                client,
                runtime,
                sock_path,
                log_path,
                on_guest_halt,
            );

            Self {
                worker: Some(worker),
                shutdown_calls,
                wait_calls,
                teardown_calls,
                quit_calls,
                cancel_send: Some(cancel_send),
                server_task: Some(server_task),
                handler_task: Some(handler_task),
                server_driver: Some(server_driver),
                server_pool: Some(server_pool),
                _tempdir: tempdir,
            }
        }

        pub(crate) fn shutdown_server(mut self) {
            self.worker.take();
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
            self.worker.take();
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
    use pal_async::DefaultPool;
    use unix_socket::UnixListener;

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
        let worker = harness.worker.as_ref().expect("worker");
        assert_eq!(worker.process_id(), 4242);

        block_on(async {
            worker.start_async().await.expect("start_async");
            assert_eq!(
                worker.query_state_async().await.expect("query_state_async"),
                VmState::Running
            );

            worker.pause_async().await.expect("pause_async");
            assert_eq!(
                worker.query_state_async().await.expect("query_state_async"),
                VmState::Paused
            );

            worker.resume_async().await.expect("resume_async");
            assert_eq!(
                worker.query_state_async().await.expect("query_state_async"),
                VmState::Running
            );

            worker
                .shutdown_async(false)
                .await
                .expect("cooperative shutdown_async");
        });
        assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.wait_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);

        harness.worker.take();
        assert_eq!(harness.quit_calls.load(Ordering::SeqCst), 1);
        harness.shutdown_server();
    }

    #[test]
    fn worker_drop_without_power_off_tears_down_cleanly() {
        let mut harness = test_support::MockServerHarness::start(5151, false);
        let worker = harness.worker.as_ref().expect("worker");
        worker.start().expect("start");

        // Drop directly without calling power_off() first.
        harness.worker.take();
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.quit_calls.load(Ordering::SeqCst), 1);
        harness.shutdown_server();
    }

    #[test]
    fn post_power_off_lifecycle_operations_are_rejected_cleanly() {
        let mut harness = test_support::MockServerHarness::start(5252, true);
        let worker = harness.worker.as_ref().expect("worker");
        worker.power_off().expect("first power_off");
        // Second power_off remains cleanly idempotent.
        worker.power_off().expect("idempotent power_off");
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);

        // Operations requiring a created VM fail cleanly with recorded diagnostics.
        assert!(worker.start().is_err());
        assert!(worker.last_error().contains("already been torn down"));
        assert!(worker.pause().is_err());
        assert!(worker.resume().is_err());
        assert!(worker.guest_shutdown(GuestPowerOp::Reboot, true).is_err());

        harness.worker.take();
        harness.shutdown_server();
    }

    #[test]
    fn graceful_shutdown_rejection_does_not_force_teardown() {
        let mut harness = test_support::MockServerHarness::start(6262, false);
        let worker = harness.worker.as_ref().expect("worker");
        worker.start().expect("start");

        // Graceful shutdown (force=false) must fail without calling TeardownVm.
        assert!(worker.shutdown(false).is_err());
        assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 1);
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            worker.query_state().expect("still running"),
            VmState::Running
        );

        // Forced shutdown (force=true) explicitly tears down the VM.
        worker.shutdown(true).expect("forced shutdown");
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 1);

        harness.worker.take();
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
    fn guest_initiated_halt_fires_on_guest_halt_callback() {
        let (tx, rx) = mesh::oneshot::<VmState>();
        let tx_slot = Arc::new(Mutex::new(Some(tx)));
        let cb: GuestHaltCallback = Arc::new(move |state| {
            if let Some(sender) = tx_slot.lock().take() {
                sender.send(state);
            }
        });

        let harness = test_support::MockServerHarness::start_with_options(8888, true, Some(cb));
        // MockServerHarness responds immediately to WaitVm, simulating a guest-initiated halt.
        let reported = block_on(rx).expect("guest halt callback should fire");
        assert_eq!(reported, VmState::Halted);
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
        let mut harness = test_support::MockServerHarness::start_with_options(7777, true, None);
        let worker = harness.worker.as_ref().expect("worker");

        worker
            .guest_shutdown(GuestPowerOp::PowerOff, true)
            .expect("Hyper-V IC power-off");
        worker
            .guest_shutdown(GuestPowerOp::Reboot, true)
            .expect("Hyper-V IC reboot");
        worker
            .guest_shutdown(GuestPowerOp::Hibernate, false)
            .expect("Hyper-V IC hibernate");

        assert_eq!(harness.shutdown_calls.load(Ordering::SeqCst), 3);
        assert_eq!(harness.teardown_calls.load(Ordering::SeqCst), 0);

        harness.worker.take();
        harness.shutdown_server();
    }
}
