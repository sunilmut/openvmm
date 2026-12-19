// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Core OpenVMM worker lifecycle manager (safe Rust).
//!
//! Spawns a dedicated out-of-process `openvmm.exe --rpc` instance per VM,
//! drives lifecycle operations over `AF_UNIX` TTRPC via `mesh_rpc::Client`
//! and `openvmm_ttrpc_vmservice`, captures COM2 serial telemetry, and cleans
//! up all threads, handles, and socket files deterministically on drop.

use crate::config::WorkerConfig;
use crate::win32;
use anyhow::Context as _;
use anyhow::bail;
use futures::executor::block_on;
use mesh_rpc::Client;
use mesh_rpc::client::ClientBuilder;
use mesh_rpc::client::UnixDialier;
use openvmm_ttrpc_vmservice as vmservice;
use pal_async::DefaultDriver;
use pal_async::DefaultPool;
use parking_lot::Mutex;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read as _;
use std::io::Write as _;
use std::os::windows::process::CommandExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
use std::process::Command;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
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
const WORKER_EXIT_WAIT: Duration = Duration::from_secs(5);
const COM2_PIPE_CONNECT_ATTEMPTS: usize = 50;
const COM2_PIPE_RETRY_DELAY: Duration = Duration::from_millis(100);

static LAUNCH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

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

/// Manages a single out-of-process `openvmm.exe` worker and its TTRPC client.
pub struct OpenVmmWorker {
    inner: Mutex<WorkerInner>,
    last_error: Mutex<String>,
    adapter_log_path: PathBuf,
    socket_path: PathBuf,
    com2_stop: Arc<AtomicBool>,
    com2_thread: Mutex<Option<JoinHandle<()>>>,
    pool_thread: Mutex<Option<JoinHandle<()>>>,
}

struct WorkerInner {
    child: Option<Child>,
    client: Option<Client>,
    driver: Option<DefaultDriver>,
    vm_created: bool,
    process_id: u32,
}

/// RAII cleanup helper that terminates a newly launched child process and
/// deletes its socket file if initialization fails before ownership moves into
/// [`OpenVmmWorker`].
struct ChildInitGuard {
    child: Option<Child>,
    socket_path: PathBuf,
}

impl ChildInitGuard {
    fn disarm(mut self) -> Child {
        self.child.take().expect("child already taken")
    }
}

impl Drop for ChildInitGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl OpenVmmWorker {
    /// Launches `openvmm.exe --rpc`, connects over `AF_UNIX` TTRPC, queries
    /// capabilities, and creates the configured VM in a paused state.
    pub fn create(config: WorkerConfig) -> anyhow::Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(&config.log_directory).with_context(|| {
            format!(
                "failed to create log directory '{}'",
                config.log_directory.display()
            )
        })?;

        let seq = LAUNCH_SEQUENCE.fetch_add(1, Ordering::Relaxed) + 1;
        let suffix = format!("{}-{seq}", config.vm_id);
        let adapter_log_path = config
            .log_directory
            .join(format!("adapter-{}.log", config.vm_id));
        let com2_log_path = config
            .log_directory
            .join(format!("com2-{}.log", config.vm_id));
        let com2_pipe_path = format!(r"\\.\pipe\vmms-openvmm-{suffix}-com2");
        let socket_path = config.log_directory.join(format!("openvmm-{suffix}.sock"));
        let worker_log_path = config.log_directory.join(format!("openvmm-{suffix}.log"));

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
            &format!("  SocketPath={}", socket_path.display()),
        );

        let _ = std::fs::remove_file(&socket_path);

        let worker_stderr = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&worker_log_path)
            .with_context(|| {
                format!(
                    "failed to open worker log file '{}'",
                    worker_log_path.display()
                )
            })?;

        let rpc_arg = format!("path={},transport=ttrpc", socket_path.display());

        // OpenVMM closes stdout immediately after binding its --rpc listener
        // (`pal::close_stdout`), so stdout must use a distinct NUL handle while
        // stderr carries continuous VmWorker tracing into `worker_log_path`.
        let child = Command::new(&config.openvmm_path)
            .arg("--rpc")
            .arg(&rpc_arg)
            .current_dir(&config.log_directory)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(worker_stderr))
            .creation_flags(win32::FLAG_CREATE_NO_WINDOW)
            .spawn()
            .with_context(|| format!("failed to launch '{}'", config.openvmm_path.display()))?;

        let process_id = child.id();
        log_line(
            &adapter_log_path,
            &format!("Launched openvmm.exe PID={process_id}"),
        );

        let init_guard = ChildInitGuard {
            child: Some(child),
            socket_path: socket_path.clone(),
        };

        let (pool_thread, driver) = DefaultPool::spawn_on_thread(format!("openvmm-rpc-{suffix}"));
        let client = build_rpc_client(&driver, &socket_path);

        let init_result = (|| -> anyhow::Result<()> {
            let caps = block_on(
                client
                    .call()
                    .timeout(Some(RPC_CONNECT_TIMEOUT))
                    .wait_ready(true)
                    .start(vmservice::Vm::CapabilitiesVm, ()),
            )
            .map_err(|status| anyhow::anyhow!("CapabilitiesVM failed: {status:?}"))?;
            log_line(
                &adapter_log_path,
                &format!(
                    "CapabilitiesVM succeeded, supported_guest_os={:?}",
                    caps.supported_guest_os
                ),
            );

            let create_req = config.to_create_vm_request(&com2_pipe_path)?;
            block_on(
                client
                    .call()
                    .timeout(Some(RPC_CALL_TIMEOUT))
                    .start(vmservice::Vm::CreateVm, create_req),
            )
            .map_err(|status| anyhow::anyhow!("CreateVM failed: {status:?}"))?;
            log_line(
                &adapter_log_path,
                "CreateVM succeeded; VM is initialized and ready for Start",
            );
            Ok(())
        })();

        if let Err(err) = init_result {
            log_line(
                &adapter_log_path,
                &format!("Initialization failed: {err:#}"),
            );
            let _ = block_on(
                client
                    .call()
                    .timeout(Some(Duration::from_secs(2)))
                    .start(vmservice::Vm::Quit, ()),
            );
            block_on(client.shutdown());
            drop(driver);
            let _ = pool_thread.join();
            return Err(err);
        }

        if let Some(com1) = &config.com1_pipe_path {
            match win32::grant_pipe_access_to_admins(com1) {
                Ok(()) => log_line(
                    &adapter_log_path,
                    &format!("Granted Admin DACL on COM1 pipe {}", com1.display()),
                ),
                Err(err) => log_line(
                    &adapter_log_path,
                    &format!(
                        "Warning: failed to set COM1 pipe ACL on {}: {err}",
                        com1.display()
                    ),
                ),
            }
        }

        let com2_stop = Arc::new(AtomicBool::new(false));
        let com2_thread =
            spawn_com2_drain_thread(com2_pipe_path, com2_log_path, Arc::clone(&com2_stop));

        let child = init_guard.disarm();

        Ok(Self {
            inner: Mutex::new(WorkerInner {
                child: Some(child),
                client: Some(client),
                driver: Some(driver),
                vm_created: true,
                process_id,
            }),
            last_error: Mutex::new(String::new()),
            adapter_log_path,
            socket_path,
            com2_stop,
            com2_thread: Mutex::new(com2_thread),
            pool_thread: Mutex::new(Some(pool_thread)),
        })
    }

    /// Returns the OS process identifier of the child `openvmm.exe` worker.
    pub fn process_id(&self) -> u32 {
        self.inner.lock().process_id
    }

    /// Duplicates the child `openvmm.exe` process handle into the current process.
    pub fn duplicate_process_handle(&self) -> anyhow::Result<HANDLE> {
        let inner = self.inner.lock();
        let child = inner
            .child
            .as_ref()
            .context("worker process handle is no longer available")?;
        win32::duplicate_process_handle(child).context("DuplicateHandle failed for worker process")
    }

    /// Starts (or resumes from initial paused state) the OpenVMM VM via `ResumeVM`.
    pub fn start(&self) -> anyhow::Result<()> {
        self.log("Start -> ResumeVM");
        self.record_result(self.call_empty(vmservice::Vm::ResumeVm, "ResumeVM"))
    }

    /// Pauses the running OpenVMM VM via `PauseVM`.
    pub fn pause(&self) -> anyhow::Result<()> {
        self.log("Pause -> PauseVM");
        self.record_result(self.call_empty(vmservice::Vm::PauseVm, "PauseVM"))
    }

    /// Resumes the paused OpenVMM VM via `ResumeVM`.
    pub fn resume(&self) -> anyhow::Result<()> {
        self.log("Resume -> ResumeVM");
        self.record_result(self.call_empty(vmservice::Vm::ResumeVm, "ResumeVM"))
    }

    /// Requests cooperative guest ACPI shutdown, falling back to [`Self::power_off`]
    /// when `force` is set or ACPI shutdown is rejected.
    pub fn shutdown(&self, force: bool) -> anyhow::Result<()> {
        self.log(&format!("Shutdown(force={force})"));
        if force {
            return self.power_off();
        }
        let res = {
            let inner = self.inner.lock();
            let client = inner
                .client
                .as_ref()
                .context("OpenVMM TTRPC client is not connected")?;
            let req = vmservice::ShutdownVmRequest {
                mechanism: vmservice::shutdown_vm_request::Mechanism::Acpi as i32,
                force: false,
                operation: vmservice::shutdown_vm_request::Operation::PowerOff as i32,
            };
            block_on(
                client
                    .call()
                    .timeout(Some(RPC_CALL_TIMEOUT))
                    .start(vmservice::Vm::ShutdownVm, req),
            )
            .map_err(|status| anyhow::anyhow!("ShutdownVM failed: {status:?}"))
        };
        if res.is_err() {
            self.log("ShutdownVM rejected; falling back to PowerOff");
            return self.power_off();
        }
        self.record_result(Ok(()))
    }

    /// Tears down the guest VM via `TeardownVM` (stopping vCPUs and releasing
    /// disks) while leaving the worker process alive until [`Drop`] sends
    /// `Quit`, so the caller can complete pending VMMS tasks before the process
    /// handle signals exit.
    pub fn power_off(&self) -> anyhow::Result<()> {
        self.log("PowerOff -> TeardownVM");
        let mut inner = self.inner.lock();

        if let Some(client) = inner.client.as_ref() {
            if inner.vm_created {
                let res = block_on(
                    client
                        .call()
                        .timeout(Some(RPC_CALL_TIMEOUT))
                        .start(vmservice::Vm::TeardownVm, ()),
                );
                if let Err(status) = res {
                    self.log(&format!(
                        "Warning: TeardownVM returned {status:?}; proceeding with shutdown"
                    ));
                }
                inner.vm_created = false;
            }
        }

        self.log("PowerOff (TeardownVM) completed");
        Ok(())
    }

    /// Queries the current VM state via `PropertiesVM`.
    pub fn query_state(&self) -> anyhow::Result<VmState> {
        let res = {
            let mut inner = self.inner.lock();
            if let Some(child) = inner.child.as_mut() {
                if child.try_wait()?.is_some() {
                    bail!("openvmm.exe worker process has exited");
                }
            }
            let client = inner
                .client
                .as_ref()
                .context("OpenVMM TTRPC client is not connected")?;
            let props = block_on(client.call().timeout(Some(RPC_CALL_TIMEOUT)).start(
                vmservice::Vm::PropertiesVm,
                vmservice::PropertiesVmRequest { types: Vec::new() },
            ))
            .map_err(|status| anyhow::anyhow!("PropertiesVM failed: {status:?}"))?;
            let proto_state = vmservice::VmState::from_i32(props.state)
                .unwrap_or(vmservice::VmState::Uninitialized);
            Ok(VmState::from(proto_state))
        };
        self.record_result(res)
    }

    /// Returns a copy of the most recent error message recorded on this worker.
    pub fn last_error(&self) -> String {
        self.last_error.lock().clone()
    }

    fn call_empty<F>(&self, rpc: F, name: &str) -> anyhow::Result<()>
    where
        F: FnOnce((), mesh::OneshotSender<Result<(), mesh_rpc::service::Status>>) -> vmservice::Vm,
    {
        let inner = self.inner.lock();
        let client = inner
            .client
            .as_ref()
            .context("OpenVMM TTRPC client is not connected")?;
        block_on(client.call().timeout(Some(RPC_CALL_TIMEOUT)).start(rpc, ()))
            .map_err(|status| anyhow::anyhow!("{name} failed: {status:?}"))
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

    fn log(&self, line: &str) {
        log_line(&self.adapter_log_path, line);
    }
}

impl Drop for OpenVmmWorker {
    fn drop(&mut self) {
        self.com2_stop.store(true, Ordering::Relaxed);

        // Shut down the RPC client and ensure the child process has exited
        // before joining the COM2 drain thread, so a blocking pipe read
        // unblocks promptly even if `power_off` was not called first.
        {
            let mut inner = self.inner.lock();
            if let Some(client) = inner.client.take() {
                if inner.vm_created {
                    let _ = block_on(
                        client
                            .call()
                            .timeout(Some(WORKER_EXIT_WAIT))
                            .start(vmservice::Vm::TeardownVm, ()),
                    );
                    inner.vm_created = false;
                }
                let _ = block_on(
                    client
                        .call()
                        .timeout(Some(Duration::from_secs(2)))
                        .start(vmservice::Vm::Quit, ()),
                );
                block_on(client.shutdown());
            }
            if let Some(mut child) = inner.child.take() {
                wait_or_kill_child(&mut child, WORKER_EXIT_WAIT, &self.adapter_log_path);
            }
            inner.driver.take();
        }

        if let Some(handle) = self.pool_thread.lock().take() {
            let _ = handle.join();
        }

        if let Some(handle) = self.com2_thread.lock().take() {
            let _ = handle.join();
        }

        let _ = std::fs::remove_file(&self.socket_path);
    }
}

fn build_rpc_client(driver: &DefaultDriver, socket_path: &Path) -> Client {
    ClientBuilder::new()
        .retry_timeout(RPC_RETRY_INTERVAL)
        .build(driver, UnixDialier::new(driver.clone(), socket_path))
}

fn wait_or_kill_child(child: &mut Child, timeout: Duration, log_path: &Path) {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => {
                log_line(log_path, "openvmm.exe did not exit within timeout; killing");
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        }
    }
}

fn spawn_com2_drain_thread(
    pipe_path: String,
    log_path: PathBuf,
    stop: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("openvmm-com2-drain".to_owned())
        .spawn(move || {
            let mut pipe = None;
            for _ in 0..COM2_PIPE_CONNECT_ATTEMPTS {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                match File::open(&pipe_path) {
                    Ok(file) => {
                        pipe = Some(file);
                        break;
                    }
                    Err(_) => std::thread::sleep(COM2_PIPE_RETRY_DELAY),
                }
            }
            let Some(mut pipe) = pipe else {
                return;
            };
            let Ok(mut out) = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&log_path)
            else {
                return;
            };

            let mut buf = [0u8; 1024];
            while !stop.load(Ordering::Relaxed) {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if out.write_all(&buf[..n]).is_err() {
                            break;
                        }
                        let _ = out.flush();
                    }
                }
            }
        })
        .ok()
}

fn log_line(path: &Path, line: &str) {
    let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) else {
        return;
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let _ = writeln!(file, "[{}.{:03}] {line}", ts.as_secs(), ts.subsec_millis());
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt as _;
    use pal_async::task::Spawn as _;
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
}
