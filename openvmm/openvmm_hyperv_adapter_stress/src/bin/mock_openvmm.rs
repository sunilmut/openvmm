// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Mock `openvmm.exe` for the Hyper-V adapter stress test.
//!
//! Serves the `vmservice` TTRPC API on the `--rpc path=<socket>` socket and
//! models VM state without running a guest. Creates a named-pipe server for
//! each serial port that the adapter connects to as a client, such as COM2.
//! When `OPENVMM_HYPERV_MOCK_FAULTS` is set, injects response delays, RPC
//! errors, hung responses, guest-initiated halts, and process crashes.

#[cfg(windows)]
fn main() {
    windows::main();
}

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
mod windows {
    use futures::StreamExt as _;
    use mesh::OneshotSender;
    use mesh_rpc::service::Code;
    use mesh_rpc::service::Status;
    use openvmm_hyperv_adapter_stress::CRASH_EXIT_CODE;
    use openvmm_hyperv_adapter_stress::FAULTS_ENV;
    use openvmm_hyperv_adapter_stress::Rng;
    use openvmm_ttrpc_vmservice as vmservice;
    use pal_async::DefaultDriver;
    use pal_async::DefaultPool;
    use pal_async::task::Spawn as _;
    use pal_async::timer::PolledTimer;
    use parking_lot::Mutex;
    use std::any::Any;
    use std::sync::Arc;
    use std::time::Duration;
    use std::time::SystemTime;
    use unix_socket::UnixListener;
    use vmservice::VmState;
    use vmservice::shutdown_vm_request::Mechanism;
    use vmservice::shutdown_vm_request::Operation;

    type Reply<T> = OneshotSender<Result<T, Status>>;

    /// Gives the TTRPC server time to send the `Quit` response before exit.
    const QUIT_EXIT_DELAY: Duration = Duration::from_millis(50);

    pub(super) fn main() {
        let Some(socket_path) = rpc_socket_path() else {
            eprintln!("usage: mock_openvmm --rpc path=<socket>,transport=ttrpc");
            std::process::exit(2);
        };
        let faults = std::env::var_os(FAULTS_ENV).is_some();
        let mut rng = Rng::new(seed());
        if faults {
            // A worker that exits before it listens.
            if rng.chance(1, 100) {
                std::process::exit(CRASH_EXIT_CODE);
            }
            // A worker that is slow to start.
            if rng.chance(5, 100) {
                std::thread::sleep(rng.millis(1, 2000));
            }
        }
        let listener = match UnixListener::bind(&socket_path) {
            Ok(listener) => listener,
            Err(err) => {
                eprintln!("mock_openvmm: failed to bind {socket_path}: {err}");
                std::process::exit(1);
            }
        };
        DefaultPool::run_with(async |driver| serve(driver, listener, faults, rng).await);
    }

    fn rpc_socket_path() -> Option<String> {
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            if arg == "--rpc" {
                let value = args.next()?;
                return value
                    .split(',')
                    .find_map(|field| field.strip_prefix("path="))
                    .map(str::to_owned);
            }
        }
        None
    }

    fn seed() -> u64 {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos() as u64);
        nanos ^ (u64::from(std::process::id()) << 32)
    }

    async fn serve(driver: DefaultDriver, listener: UnixListener, faults: bool, rng: Rng) {
        let mut server = mesh_rpc::Server::new();
        let mut requests = server.add_service::<vmservice::Vm>();
        let (_cancel_send, cancel_recv) = mesh::oneshot();
        let server_driver = driver.clone();
        driver
            .spawn("rpc-server", async move {
                if let Err(err) = server.run(&server_driver, listener, cancel_recv).await {
                    eprintln!("mock_openvmm: RPC server failed: {err:#}");
                    std::process::exit(1);
                }
            })
            .detach();

        let mock = Arc::new(Mock {
            driver: driver.clone(),
            faults,
            state: Mutex::new(MockState {
                rng,
                created: false,
                vm_state: VmState::Uninitialized,
                halted: false,
                halt_waiters: Vec::new(),
                hung: Vec::new(),
            }),
        });
        while let Some((_ctx, request)) = requests.next().await {
            let mock = mock.clone();
            driver
                .spawn("request", async move { mock.handle(request).await })
                .detach();
        }
    }

    enum Fault {
        None,
        Delay(Duration),
        Fail,
        Hang,
        Crash,
    }

    struct Mock {
        driver: DefaultDriver,
        faults: bool,
        state: Mutex<MockState>,
    }

    struct MockState {
        rng: Rng,
        created: bool,
        vm_state: VmState,
        halted: bool,
        halt_waiters: Vec<Reply<()>>,
        /// Requests that are never answered.
        hung: Vec<Box<dyn Any + Send>>,
    }

    impl MockState {
        fn transition(&mut self, from: &[VmState], to: VmState) -> Result<(), Status> {
            if !self.created || !from.contains(&self.vm_state) {
                return Err(status(
                    Code::FailedPrecondition,
                    format!("invalid transition {:?} -> {to:?}", self.vm_state),
                ));
            }
            self.vm_state = to;
            Ok(())
        }

        fn halt(&mut self, to: VmState) {
            self.vm_state = to;
            self.halted = true;
            for waiter in self.halt_waiters.drain(..) {
                waiter.send(Ok(()));
            }
        }
    }

    impl Mock {
        async fn handle(self: Arc<Self>, request: vmservice::Vm) {
            let long_poll = matches!(request, vmservice::Vm::WaitVm(..));
            match self.pick_fault(long_poll) {
                Fault::None => {}
                Fault::Delay(delay) => {
                    PolledTimer::new(&self.driver).sleep(delay).await;
                }
                Fault::Fail => {
                    fail(request, Code::Internal, "injected failure");
                    return;
                }
                Fault::Hang => {
                    self.state.lock().hung.push(Box::new(request));
                    return;
                }
                Fault::Crash => std::process::exit(CRASH_EXIT_CODE),
            }
            self.dispatch(request);
        }

        fn pick_fault(&self, long_poll: bool) -> Fault {
            if !self.faults {
                return Fault::None;
            }
            let rng = &mut self.state.lock().rng;
            let roll = rng.below(10_000);
            if long_poll {
                return if roll < 50 { Fault::Fail } else { Fault::None };
            }
            match roll {
                0..20 => Fault::Crash,
                20..40 => Fault::Hang,
                40..240 => Fault::Fail,
                240..290 => Fault::Delay(rng.millis(1000, 3000)),
                290..790 => Fault::Delay(rng.millis(20, 500)),
                790..3790 => Fault::Delay(rng.millis(1, 20)),
                _ => Fault::None,
            }
        }

        fn dispatch(self: &Arc<Self>, request: vmservice::Vm) {
            use vmservice::Vm;
            let mut state = self.state.lock();
            match request {
                Vm::CapabilitiesVm((), reply) => reply.send(Ok(Default::default())),
                Vm::CreateVm(request, reply) => {
                    if state.created {
                        reply.send(Err(status(Code::FailedPrecondition, "VM already exists")));
                        return;
                    }
                    state.created = true;
                    state.vm_state = VmState::Paused;
                    serve_serial_ports(&request);
                    reply.send(Ok(()));
                }
                Vm::ResumeVm((), reply) => {
                    let result =
                        state.transition(&[VmState::Paused, VmState::Running], VmState::Running);
                    if result.is_ok() && self.faults && state.rng.chance(2, 100) {
                        let delay = state.rng.millis(1, 1000);
                        self.halt_after(delay, VmState::Halted);
                    }
                    reply.send(result);
                }
                Vm::PauseVm((), reply) => {
                    reply.send(
                        state.transition(&[VmState::Running, VmState::Paused], VmState::Paused),
                    );
                }
                Vm::ShutdownVm(request, reply) => self.shutdown(&mut state, request, reply),
                Vm::TeardownVm((), reply) => {
                    state.halt(VmState::Uninitialized);
                    reply.send(Ok(()));
                }
                Vm::WaitVm((), reply) => {
                    if state.halted {
                        reply.send(Ok(()));
                    } else {
                        state.halt_waiters.push(reply);
                    }
                }
                Vm::PropertiesVm(_, reply) => reply.send(Ok(vmservice::PropertiesVmResponse {
                    state: state.vm_state as i32,
                    ..Default::default()
                })),
                Vm::Quit((), reply) => {
                    reply.send(Ok(()));
                    let driver = self.driver.clone();
                    self.driver
                        .spawn("quit", async move {
                            PolledTimer::new(&driver).sleep(QUIT_EXIT_DELAY).await;
                            std::process::exit(0);
                        })
                        .detach();
                }
                request => fail(
                    request,
                    Code::Unimplemented,
                    "not implemented by mock_openvmm",
                ),
            }
        }

        fn shutdown(
            self: &Arc<Self>,
            state: &mut MockState,
            request: vmservice::ShutdownVmRequest,
            reply: Reply<()>,
        ) {
            if !state.created || state.vm_state != VmState::Running {
                reply.send(Err(status(Code::FailedPrecondition, "VM is not running")));
                return;
            }
            let ic = request.mechanism == Mechanism::HypervIc as i32;
            if !ic && request.mechanism != Mechanism::Acpi as i32 {
                reply.send(Err(status(Code::InvalidArgument, "unknown mechanism")));
                return;
            }
            if ic && self.faults && state.rng.chance(1, 10) {
                reply.send(Err(status(
                    Code::FailedPrecondition,
                    "shutdown IC is not connected",
                )));
                return;
            }
            reply.send(Ok(()));
            // A rebooting guest keeps running. A guest can ignore the request.
            if (ic && request.operation == Operation::Reboot as i32)
                || (self.faults && state.rng.chance(1, 100))
            {
                return;
            }
            let delay = if self.faults {
                state.rng.millis(1, 300)
            } else {
                Duration::ZERO
            };
            self.halt_after(delay, VmState::Halted);
        }

        fn halt_after(self: &Arc<Self>, delay: Duration, to: VmState) {
            let this = self.clone();
            self.driver
                .spawn("guest-halt", async move {
                    PolledTimer::new(&this.driver).sleep(delay).await;
                    let mut state = this.state.lock();
                    if matches!(state.vm_state, VmState::Running | VmState::Paused) {
                        state.halt(to);
                    }
                })
                .detach();
        }
    }

    fn status(code: Code, message: impl Into<String>) -> Status {
        Status {
            code: code as i32,
            message: message.into(),
            details: Vec::new(),
        }
    }

    fn reject<T>(reply: Reply<T>, code: Code, message: &str) {
        reply.send(Err(status(code, message)));
    }

    fn fail(request: vmservice::Vm, code: Code, message: &str) {
        use vmservice::Vm;
        match request {
            Vm::CreateVm(_, reply)
            | Vm::TeardownVm(_, reply)
            | Vm::PauseVm(_, reply)
            | Vm::ResumeVm(_, reply)
            | Vm::ResizeRam(_, reply)
            | Vm::ShutdownVm(_, reply)
            | Vm::WaitVm(_, reply)
            | Vm::AddPcieDevice(_, reply)
            | Vm::RemovePcieDevice(_, reply)
            | Vm::AddVpciDevice(_, reply)
            | Vm::RemoveVpciDevice(_, reply)
            | Vm::Quit(_, reply) => reject(reply, code, message),
            Vm::SaveVm(_, reply) => reject(reply, code, message),
            Vm::RestoreVm(_, reply) => reject(reply, code, message),
            Vm::CapabilitiesVm(_, reply) => reject(reply, code, message),
            Vm::PropertiesVm(_, reply) => reject(reply, code, message),
            Vm::ModifyResource(_, reply) => reject(reply, code, message),
            Vm::GetPcieRemovalStatus(_, reply) => reject(reply, code, message),
        }
    }

    fn serve_serial_ports(request: &vmservice::CreateVmRequest) {
        let ports = request
            .config
            .iter()
            .filter_map(|config| config.serial_config.as_ref())
            .flat_map(|serial| &serial.ports);
        for port in ports {
            if !port.connect {
                com_pipe::spawn_server(port.socket_path.clone());
            }
        }
    }

    mod com_pipe {
        // UNSAFETY: Win32 named-pipe calls.
        #![expect(unsafe_code)]

        use std::fs::File;
        use std::io;
        use std::io::Write as _;
        use std::os::windows::io::AsRawHandle as _;
        use std::os::windows::io::FromRawHandle as _;
        use std::os::windows::io::OwnedHandle;
        use std::time::Duration;
        use windows_sys::Win32::Foundation::ERROR_PIPE_CONNECTED;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows_sys::Win32::System::Pipes::ConnectNamedPipe;
        use windows_sys::Win32::System::Pipes::CreateNamedPipeW;
        use windows_sys::Win32::System::Pipes::PIPE_REJECT_REMOTE_CLIENTS;
        use windows_sys::Win32::System::Pipes::PIPE_TYPE_BYTE;
        use windows_sys::Win32::System::Pipes::PIPE_WAIT;

        const PIPE_BUFFER_BYTES: u32 = 4096;
        const OUTPUT_INTERVAL: Duration = Duration::from_millis(50);

        /// Serves serial output on `path` until the client disconnects.
        pub(super) fn spawn_server(path: String) {
            std::thread::spawn(move || {
                if let Err(err) = serve(&path) {
                    eprintln!("mock_openvmm: serial pipe {path}: {err}");
                }
            });
        }

        fn serve(path: &str) -> io::Result<()> {
            let wide: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
            // SAFETY: `wide` is NUL-terminated and outlives the call. Null
            // security attributes select the default security descriptor.
            let handle = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    PIPE_BUFFER_BYTES,
                    PIPE_BUFFER_BYTES,
                    0,
                    std::ptr::null(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `handle` is a valid pipe handle that nothing else owns.
            let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
            // SAFETY: `handle` is a valid synchronous pipe server handle.
            if unsafe { ConnectNamedPipe(handle.as_raw_handle(), std::ptr::null_mut()) } == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) {
                    return Err(err);
                }
            }
            let mut pipe = File::from(handle);
            for line in 0u64.. {
                write!(pipe, "mock_openvmm serial line {line}\r\n")?;
                std::thread::sleep(OUTPUT_INTERVAL);
            }
            Ok(())
        }
    }
}
