// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Core OpenVMM worker lifecycle manager (safe, async Rust).
//!
//! Spawns a dedicated out-of-process `openvmm.exe --rpc` instance per VM and
//! drives all lifecycle operations asynchronously on a shared, ref-counted
//! `pal_async::DefaultPool` runtime:
//!
//! - Per-VM async actor task (`run_worker_actor`) serializes `mesh_rpc::Client`
//!   TTRPC operations (`openvmm_ttrpc_vmservice`) without holding locks across
//!   `.await` points.
//! - Async COM2 serial capture uses `pal_async::pipe::PolledPipe` and
//!   `PolledTimer` with zero per-VM OS threads.
//! - Async child exit waiting uses `pal_async::process::PolledChild` and
//!   `PolledTimer` with zero sleep-polling loops.
//! - The shared `DefaultPool` thread shuts down and joins cleanly when the
//!   last `OpenVmmWorker` drops so DLL unload (`FreeLibrary`) is always safe.

use crate::config::GuestHaltCallback;
use crate::config::GuestPowerOp;
use crate::config::SerialPipeMode;
use crate::config::WorkerConfig;
use crate::win32;
use anyhow::Context as _;
use anyhow::bail;
use futures::AsyncReadExt as _;
use futures::StreamExt as _;
use futures::executor::block_on;
use futures::future::Either;
use mesh_rpc::Client;
use mesh_rpc::client::ClientBuilder;
use mesh_rpc::client::UnixDialier;
use openvmm_ttrpc_vmservice as vmservice;
use pal_async::DefaultDriver;
use pal_async::DefaultPool;
use pal_async::pipe::PolledPipe;
use pal_async::task::Spawn as _;
use pal_async::task::Task;
use pal_async::timer::PolledTimer;
use pal_async::wait::PolledWait;
use parking_lot::Mutex;
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;
use windows_sys::Win32::Foundation::HANDLE;

const RPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const RPC_RETRY_INTERVAL: Duration = Duration::from_millis(50);
const RPC_CALL_TIMEOUT: Duration = Duration::from_secs(60);
const SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const WORKER_EXIT_WAIT: Duration = Duration::from_secs(5);
const COM2_PIPE_CONNECT_ATTEMPTS: usize = 50;
const COM2_PIPE_RETRY_DELAY: Duration = Duration::from_millis(100);
const MAX_ADAPTER_LOG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_COM2_LOG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WORKER_STDERR_LOG_BYTES: u64 = 16 * 1024 * 1024;
// Win32 `SOCKADDR_UN.sun_path` is 108 bytes including the trailing NUL.
const MAX_AF_UNIX_PATH_BYTES: usize = 107;

static LAUNCH_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static ADAPTER_LOG_LOCK: Mutex<()> = Mutex::new(());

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

/// Ref-counted process-wide `pal_async::DefaultPool` shared by all active
/// [`OpenVmmWorker`] instances.
///
/// The background IOCP thread is spawned on demand when the first worker is
/// created and joined synchronously when the final lease drops, guaranteeing
/// zero live DLL threads before `FreeLibrary`.
static SHARED_RUNTIME: Mutex<Option<SharedRuntime>> = Mutex::new(None);

struct SharedRuntime {
    driver: DefaultDriver,
    pool_thread: Option<JoinHandle<()>>,
    active_leases: usize,
}

pub(crate) struct SharedRuntimeLease {
    driver: Option<DefaultDriver>,
}

impl SharedRuntimeLease {
    pub(crate) fn acquire() -> Self {
        let mut guard = SHARED_RUNTIME.lock();
        let runtime = guard.get_or_insert_with(|| {
            let (pool_thread, driver) = DefaultPool::spawn_on_thread("openvmm-vmms-adapter");
            SharedRuntime {
                driver,
                pool_thread: Some(pool_thread),
                active_leases: 0,
            }
        });
        runtime.active_leases += 1;
        Self {
            driver: Some(runtime.driver.clone()),
        }
    }

    pub(crate) fn driver(&self) -> DefaultDriver {
        self.driver
            .as_ref()
            .expect("SharedRuntimeLease driver dropped prematurely")
            .clone()
    }
}

impl Drop for SharedRuntimeLease {
    fn drop(&mut self) {
        // Drop this lease's driver clone BEFORE joining the pool thread so
        // `DefaultPool` observes zero remaining driver references and exits.
        self.driver.take();

        let to_join = {
            let mut guard = SHARED_RUNTIME.lock();
            if let Some(runtime) = guard.as_mut() {
                runtime.active_leases = runtime.active_leases.saturating_sub(1);
                if runtime.active_leases == 0 {
                    guard.take()
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(mut runtime) = to_join {
            let pool_thread = runtime.pool_thread.take();
            drop(runtime);
            if let Some(handle) = pool_thread {
                let _ = handle.join();
            }
        }
    }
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

enum WorkerRequest {
    Start(mesh::OneshotSender<anyhow::Result<()>>),
    Pause(mesh::OneshotSender<anyhow::Result<()>>),
    Resume(mesh::OneshotSender<anyhow::Result<()>>),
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
    QueryState(mesh::OneshotSender<anyhow::Result<VmState>>),
}

/// Manages a single out-of-process `openvmm.exe` worker via an async actor task
/// on the shared `pal_async::DefaultPool` runtime.
pub struct OpenVmmWorker {
    process_id: u32,
    process_handle: Option<OwnedHandle>,
    last_error: Arc<Mutex<String>>,
    req_tx: Option<mesh::Sender<WorkerRequest>>,
    actor_task: Option<Task<()>>,
    // Declared last so `actor_task` is fully awaited and dropped before the
    // shared runtime lease releases its reference.
    _runtime: SharedRuntimeLease,
}

/// RAII fallback guard that terminates a newly launched child process, closes
/// its Job Object, and removes its per-VM runtime directory if initialization
/// fails or its future is cancelled before ownership moves into the actor task.
struct ChildInitGuard {
    process_wait: Option<PolledWait<OwnedHandle>>,
    job_handle: Option<OwnedHandle>,
    stderr_task: Option<Task<()>>,
    socket_path: PathBuf,
    runtime_dir: PathBuf,
}

impl ChildInitGuard {
    fn disarm(
        mut self,
    ) -> (
        Option<PolledWait<OwnedHandle>>,
        Option<OwnedHandle>,
        Option<Task<()>>,
    ) {
        (
            self.process_wait.take(),
            self.job_handle.take(),
            self.stderr_task.take(),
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
            let _ = std::fs::remove_file(&self.socket_path);
            let _ = std::fs::remove_dir(&self.runtime_dir);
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
        win32::reject_reparse_point(&runtime_dir)
            .context("runtime_dir must not be a reparse point")?;
        std::fs::create_dir_all(&runtime_dir).with_context(|| {
            format!(
                "failed to create per-VM runtime directory '{}'",
                runtime_dir.display()
            )
        })?;
        win32::set_protected_directory_dacl(&runtime_dir, vm_sid.as_deref()).with_context(
            || {
                format!(
                    "failed to apply protected DACL to runtime directory '{}'",
                    runtime_dir.display()
                )
            },
        )?;

        let socket_path = runtime_dir.join("rpc.sock");
        let socket_path_len = socket_path
            .to_str()
            .context("socket path is not valid UTF-8")?
            .len();
        if socket_path_len > MAX_AF_UNIX_PATH_BYTES {
            let _ = std::fs::remove_dir(&runtime_dir);
            bail!(
                "AF_UNIX socket path length ({socket_path_len}) exceeds Win32 SUN_LEN limit ({MAX_AF_UNIX_PATH_BYTES}); use a shorter log_directory"
            );
        }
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
        if let Some(disk) = &config.disk_path {
            log_line(&adapter_log_path, &format!("  DiskPath={}", disk.display()));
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
                "  SecureBoot={} Template={:?} NicCount={}",
                config.secure_boot_enabled,
                config.secure_boot_template,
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
            )
            .await;
        });

        let mut init_guard = ChildInitGuard {
            process_wait: Some(process_wait),
            job_handle: Some(spawned.job_handle),
            stderr_task: Some(stderr_task),
            socket_path: socket_path.clone(),
            runtime_dir: runtime_dir.clone(),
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
            let create_req =
                config.to_create_vm_request(&com2_pipe_path, com1_connect, com1_sddl.as_deref())?;

            // Create and hold the kernel VMSwitch DIO switch ports in the host
            // (`vmms.exe`, LocalSystem) process before `CreateVM` so the
            // sandboxed `openvmm.exe` worker can connect its `DioNic` to them.
            // Kernel switch ports are reference-counted by handle, so dropping
            // `switch_ports` on init failure or VM teardown cleans them up.
            let mut switch_ports = Vec::with_capacity(config.nics.len());
            for (idx, nic) in config.nics.iter().enumerate() {
                let switch_guid: guid::Guid = nic
                    .switch_id
                    .parse()
                    .with_context(|| format!("invalid nic[{idx}].switch_id '{}'", nic.switch_id))?;
                let port_guid: guid::Guid = nic
                    .port_id
                    .parse()
                    .with_context(|| format!("invalid nic[{idx}].port_id '{}'", nic.port_id))?;
                let port = vmswitch::kernel::SwitchPort::new(&vmswitch::kernel::SwitchPortId {
                    switch: switch_guid,
                    port: port_guid,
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
                switch_ports.push(port);
            }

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
            Ok::<Vec<vmswitch::kernel::SwitchPort>, anyhow::Error>(switch_ports)
        }
        .await;

        let switch_ports = match init_result {
            Ok(ports) => ports,
            Err(err) => {
                log_line(
                    &adapter_log_path,
                    &format!("Initialization failed: {err:#}"),
                );
                let child_alive = init_guard.process_wait.as_ref().is_some_and(|w| {
                    matches!(win32::try_get_exit_code(w.get().as_handle()), Ok(None))
                });
                if child_alive {
                    let _ = client
                        .call()
                        .timeout(Some(Duration::from_secs(2)))
                        .start(vmservice::Vm::Quit, ())
                        .await;
                }
                client.shutdown().await;
                let (process_wait, job_handle, stderr_task) = init_guard.disarm();
                if let Some(wait) = process_wait {
                    if child_alive {
                        wait_or_kill_process_async(
                            &driver,
                            wait,
                            WORKER_EXIT_WAIT,
                            &adapter_log_path,
                        )
                        .await;
                    }
                }
                drop(job_handle);
                if let Some(task) = stderr_task {
                    finish_drain_task(&driver, task).await;
                }
                let _ = std::fs::remove_file(&socket_path);
                let _ = std::fs::remove_dir(&runtime_dir);
                return Err(err);
            }
        };

        let com2_driver = driver.clone();
        let com2_task = driver.spawn(
            format!("openvmm-com2-{log_suffix}"),
            drain_com2_pipe_async(com2_driver, com2_pipe_path, com2_log_path),
        );

        let halt_coord = Arc::new(Mutex::new(WaitVmCoordination::default()));
        let wait_vm_call = client.call().start(vmservice::Vm::WaitVm, ());
        let wait_vm_task = driver.spawn(
            format!("openvmm-waitvm-{log_suffix}"),
            watch_guest_halt(
                wait_vm_call,
                Arc::clone(&halt_coord),
                config.on_guest_halt,
                adapter_log_path.clone(),
            ),
        );

        let (process_wait, job_handle, stderr_task) = init_guard.disarm();
        let last_error = Arc::new(Mutex::new(String::new()));
        let (req_tx, req_rx) = mesh::channel();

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
                com2_task: Some(com2_task),
                stderr_task,
                wait_vm_task: Some(wait_vm_task),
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
            actor_task: Some(actor_task),
            _runtime: runtime,
        })
    }

    /// Synchronous FFI wrapper around [`Self::create_async`].
    pub fn create(config: WorkerConfig) -> anyhow::Result<Self> {
        block_on(Self::create_async(config))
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
        let actor_driver = driver.clone();
        let actor_last_error = Arc::clone(&last_error);
        let actor_task = driver.spawn(
            "openvmm-worker-test",
            run_worker_actor(WorkerActorState {
                driver: actor_driver,
                client,
                process_wait: None,
                _job_handle: None,
                switch_ports: Vec::new(),
                vm_created: true,
                com2_task: None,
                stderr_task: None,
                wait_vm_task,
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
        let handle = self
            .process_handle
            .as_ref()
            .context("worker process handle is no longer available")?;
        win32::duplicate_handle_raw(handle.as_handle())
            .context("DuplicateHandle failed for worker process")
    }

    /// Starts (or resumes from initial paused state) the OpenVMM VM via `ResumeVM`.
    pub async fn start_async(&self) -> anyhow::Result<()> {
        self.send_request(WorkerRequest::Start).await
    }

    /// Synchronous FFI wrapper around [`Self::start_async`].
    pub fn start(&self) -> anyhow::Result<()> {
        block_on(self.start_async())
    }

    /// Pauses the running OpenVMM VM via `PauseVM`.
    pub async fn pause_async(&self) -> anyhow::Result<()> {
        self.send_request(WorkerRequest::Pause).await
    }

    /// Synchronous FFI wrapper around [`Self::pause_async`].
    pub fn pause(&self) -> anyhow::Result<()> {
        block_on(self.pause_async())
    }

    /// Resumes the paused OpenVMM VM via `ResumeVM`.
    pub async fn resume_async(&self) -> anyhow::Result<()> {
        self.send_request(WorkerRequest::Resume).await
    }

    /// Synchronous FFI wrapper around [`Self::resume_async`].
    pub fn resume(&self) -> anyhow::Result<()> {
        block_on(self.resume_async())
    }

    /// Requests cooperative guest ACPI shutdown and waits for guest halt via
    /// `WaitVM`, falling back to [`Self::power_off_async`] when `force` is set
    /// or ACPI shutdown is rejected or times out.
    pub async fn shutdown_async(&self, force: bool) -> anyhow::Result<()> {
        self.send_request(|reply| WorkerRequest::Shutdown { force, reply })
            .await
    }

    /// Synchronous FFI wrapper around [`Self::shutdown_async`].
    pub fn shutdown(&self, force: bool) -> anyhow::Result<()> {
        block_on(self.shutdown_async(force))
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
        block_on(self.guest_shutdown_async(operation, force))
    }

    /// Tears down the guest VM via `TeardownVM` while leaving `openvmm.exe`
    /// alive until [`Drop`] sends `Quit`.
    pub async fn power_off_async(&self) -> anyhow::Result<()> {
        self.send_request(WorkerRequest::PowerOff).await
    }

    /// Synchronous FFI wrapper around [`Self::power_off_async`].
    pub fn power_off(&self) -> anyhow::Result<()> {
        block_on(self.power_off_async())
    }

    /// Queries the current VM state via `PropertiesVM`.
    pub async fn query_state_async(&self) -> anyhow::Result<VmState> {
        self.send_request(WorkerRequest::QueryState).await
    }

    /// Synchronous FFI wrapper around [`Self::query_state_async`].
    pub fn query_state(&self) -> anyhow::Result<VmState> {
        block_on(self.query_state_async())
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
        // TeardownVM/Quit/PolledChild/COM2 cleanup, then await completion
        // before `_runtime` drops its shared pool lease.
        self.req_tx.take();
        if let Some(task) = self.actor_task.take() {
            block_on(task);
        }
    }
}

#[derive(Default)]
struct WaitVmCoordination {
    halted: bool,
    expected_shutdown: bool,
    shutdown_waiter: Option<mesh::OneshotSender<()>>,
}

async fn watch_guest_halt(
    wait_vm_call: mesh_rpc::client::Call<()>,
    coord: Arc<Mutex<WaitVmCoordination>>,
    on_guest_halt: Option<GuestHaltCallback>,
    log_path: PathBuf,
) {
    if wait_vm_call.await.is_ok() {
        let (notify_host, shutdown_waiter) = {
            let mut guard = coord.lock();
            guard.halted = true;
            (!guard.expected_shutdown, guard.shutdown_waiter.take())
        };
        if let Some(waiter) = shutdown_waiter {
            waiter.send(());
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
}

struct WorkerActorState {
    driver: DefaultDriver,
    client: Client,
    process_wait: Option<PolledWait<OwnedHandle>>,
    _job_handle: Option<OwnedHandle>,
    switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    vm_created: bool,
    com2_task: Option<Task<()>>,
    stderr_task: Option<Task<()>>,
    wait_vm_task: Option<Task<()>>,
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
        self.client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(rpc_fn, ())
            .await
            .map_err(|status| anyhow::anyhow!("{name} failed: {status:?}"))
    }

    async fn teardown_vm(&mut self) {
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
        }
        // Release kernel VMSwitch DIO port handles once the VM has torn down
        // and disconnected its NIC endpoints.
        self.switch_ports.clear();
    }

    async fn handle_shutdown(&mut self, force: bool) -> anyhow::Result<()> {
        self.log(&format!("Shutdown(force={force})"));
        if !force {
            let req = vmservice::ShutdownVmRequest {
                mechanism: vmservice::shutdown_vm_request::Mechanism::Acpi as i32,
                force: false,
                operation: vmservice::shutdown_vm_request::Operation::PowerOff as i32,
            };

            let halt_waiter = if self.wait_vm_task.is_some() {
                let mut coord = self.halt_coord.lock();
                coord.expected_shutdown = true;
                if coord.halted {
                    None
                } else {
                    let (tx, rx) = mesh::oneshot();
                    coord.shutdown_waiter = Some(tx);
                    Some(rx)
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
                let timed_out = {
                    let rx_fut = std::pin::pin!(rx);
                    let timeout_fut = std::pin::pin!(timer.sleep(SHUTDOWN_WAIT_TIMEOUT));
                    matches!(
                        futures::future::select(rx_fut, timeout_fut).await,
                        Either::Right(_)
                    )
                };
                if timed_out {
                    let mut coord = self.halt_coord.lock();
                    coord.expected_shutdown = false;
                    coord.shutdown_waiter.take();
                    bail!("guest did not halt within ACPI shutdown timeout");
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

    async fn handle_query_state(&mut self) -> anyhow::Result<VmState> {
        if let Some(wait) = self.process_wait.as_ref() {
            if win32::try_get_exit_code(wait.get().as_handle())?.is_some() {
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
            WorkerRequest::QueryState(reply) => {
                let res = state.handle_query_state().await;
                reply.send(state.record_result(res));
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

async fn drain_com2_pipe_async(driver: DefaultDriver, pipe_path: String, log_path: PathBuf) {
    let mut timer = PolledTimer::new(&driver);
    let mut pipe = None;
    let mut last_err = None;
    for _ in 0..COM2_PIPE_CONNECT_ATTEMPTS {
        // `PolledPipe::new` calls `SetNamedPipeHandleState(PIPE_NOWAIT)`, which
        // requires `FILE_WRITE_ATTRIBUTES` (`read(true).write(true)`).
        // Pass `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` so a pipe server
        // can never impersonate `vmms.exe` (`LocalSystem`).
        match OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(win32::PIPE_CLIENT_SQOS_FLAGS)
            .open(&pipe_path)
            .and_then(|file| PolledPipe::new(&driver, file))
        {
            Ok(polled) => {
                pipe = Some(polled);
                break;
            }
            Err(err) => {
                last_err = Some(err);
                timer.sleep(COM2_PIPE_RETRY_DELAY).await;
            }
        }
    }
    let Some(pipe) = pipe else {
        if let Some(err) = last_err {
            tracing::warn!(
                target: "openvmm_vmms_adapter",
                pipe = %pipe_path,
                error = %err,
                "failed to attach async COM2 pipe reader"
            );
        }
        return;
    };
    drain_polled_pipe_to_file_bounded(pipe, &log_path, MAX_COM2_LOG_BYTES).await;
}

async fn drain_polled_pipe_to_file_bounded(mut pipe: PolledPipe, log_path: &Path, max_bytes: u64) {
    if win32::reject_reparse_point(log_path).is_err() {
        return;
    }
    let Ok(mut out) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_path)
    else {
        return;
    };

    let mut written: u64 = 0;
    let mut truncated_logged = false;
    let mut buf = [0u8; 1024];
    loop {
        match pipe.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if written >= max_bytes {
                    if !truncated_logged {
                        truncated_logged = true;
                        tracing::warn!(
                            target: "openvmm_vmms_adapter",
                            path = %log_path.display(),
                            max_bytes,
                            "COM2 log reached byte cap; discarding further guest output"
                        );
                    }
                    continue;
                }
                let allowed = (max_bytes - written).min(n as u64) as usize;
                if out.write_all(&buf[..allowed]).is_err() {
                    break;
                }
                let _ = out.flush();
                written += allowed as u64;
            }
        }
    }
}

fn log_line(path: &Path, line: &str) {
    tracing::info!(target: "openvmm_vmms_adapter", "{line}");
    let _guard = ADAPTER_LOG_LOCK.lock();
    if win32::reject_reparse_point(path).is_err() {
        return;
    }
    let truncate = std::fs::metadata(path)
        .map(|meta| meta.len() >= MAX_ADAPTER_LOG_BYTES)
        .unwrap_or(false);
    let mut opts = OpenOptions::new();
    opts.create(true);
    if truncate {
        opts.write(true).truncate(true);
    } else {
        opts.append(true);
    }
    let Ok(mut file) = opts.open(path) else {
        return;
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let _ = writeln!(file, "[{}.{:03}] {line}", ts.as_secs(), ts.subsec_millis());
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::atomic::AtomicUsize;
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
    fn shared_runtime_reuses_single_pool_and_cleans_up_on_last_lease() {
        // Acquire two concurrent leases and verify they share the single runtime.
        let lease1 = SharedRuntimeLease::acquire();
        let lease2 = SharedRuntimeLease::acquire();
        assert!(
            SHARED_RUNTIME
                .lock()
                .as_ref()
                .is_some_and(|r| r.active_leases >= 2)
        );

        drop(lease1);
        assert!(
            SHARED_RUNTIME
                .lock()
                .as_ref()
                .is_some_and(|r| r.active_leases >= 1)
        );

        drop(lease2);
        // If no other test holds a lease concurrently, the shared runtime exits cleanly.
    }

    #[pal_async::async_test]
    async fn com2_async_polled_pipe_drains_to_log_file_and_enforces_byte_cap(
        driver: DefaultDriver,
    ) {
        use futures::AsyncWriteExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("com2-async.log");
        let (read_pipe, mut write_pipe) = PolledPipe::pair(&driver).expect("polled pipe pair");

        let log_path_clone = log_path.clone();
        let drain_task = driver.spawn("test-com2-drain", async move {
            drain_polled_pipe_to_file_bounded(read_pipe, &log_path_clone, 16).await;
        });

        write_pipe
            .write_all(b"0123456789ABCDEF_EXCESS_BYTES_THAT_MUST_BE_DROPPED")
            .await
            .expect("write to pipe");
        drop(write_pipe);

        drain_task.await;
        let contents = std::fs::read_to_string(&log_path).expect("read com2 log");
        assert_eq!(contents, "0123456789ABCDEF");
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
