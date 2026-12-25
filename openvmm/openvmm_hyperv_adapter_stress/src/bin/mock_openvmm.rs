// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Mock `openvmm.exe` for the Hyper-V adapter stress test.
//!
//! Serves the `vmservice` TTRPC API on the `--rpc path=<socket>` socket and
//! models VM state without running a guest. Creates a named-pipe server for
//! each serial port that the adapter connects to as a client, such as COM2.
//!
//! When `OPENVMM_HYPERV_MOCK_FAULTS` is set, injects:
//!
//! - Startup faults: exit before or right after listening, slow start, and
//!   listening without ever serving.
//! - Request faults: delays, error replies, dropped replies, hung requests,
//!   and crashes before or after the request takes effect.
//! - Channel faults: dropped RPC connections and crashes at random times.
//! - Guest events: halts, resets, reset storms that can end in a halt, and
//!   integration component connect/disconnect storms.
//!
//! A decimal value seeds the fault generator. Each mock mixes it with its
//! socket path and prints the result to stderr, which the adapter writes to
//! the worker log.

#[cfg(windows)]
fn main() {
    windows::main();
}

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
mod windows {
    use futures::FutureExt as _;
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
    use pal_async::socket::PolledSocket;
    use pal_async::task::Spawn as _;
    use pal_async::timer::PolledTimer;
    use parking_lot::Mutex;
    use std::any::Any;
    use std::collections::BTreeMap;
    use std::collections::HashMap;
    use std::path::Path;
    use std::pin::pin;
    use std::sync::Arc;
    use std::time::Duration;
    use unicycle::FuturesUnordered;
    use unix_socket::UnixListener;
    use vmservice::VmState;
    use vmservice::get_heartbeat_status_response::ApplicationState;
    use vmservice::get_heartbeat_status_response::Status as HeartbeatStatus;
    use vmservice::shutdown_vm_request::Mechanism;
    use vmservice::shutdown_vm_request::Operation;

    type Reply<T> = OneshotSender<Result<T, Status>>;

    /// Gives the TTRPC server time to send the `Quit` response before exit.
    const QUIT_EXIT_DELAY: Duration = Duration::from_millis(50);
    /// The file that marks a directory as a saved snapshot.
    const MANIFEST: &str = "manifest.json";

    pub(super) fn main() {
        let Some(socket_path) = rpc_socket_path() else {
            eprintln!("usage: mock_openvmm --rpc path=<socket>,transport=ttrpc");
            std::process::exit(2);
        };
        let run_seed = std::env::var(FAULTS_ENV).ok();
        let faults = run_seed.is_some();
        let seed = seed(run_seed.as_deref(), &socket_path);
        let mut rng = Rng::new(seed);
        if faults {
            eprintln!("mock_openvmm: fault seed {seed:#018x}");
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
        if faults {
            match rng.below(1000) {
                // A worker that exits right after it starts listening.
                0..5 => std::process::exit(CRASH_EXIT_CODE),
                // A worker that accepts connections but never answers.
                5..10 => loop {
                    std::thread::park();
                },
                _ => {}
            }
        }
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

    /// Mixes the run seed with the socket path, which holds a random nonce
    /// for each launch, so every mock gets a different fault sequence.
    fn seed(run_seed: Option<&str>, socket_path: &str) -> u64 {
        let base = run_seed.and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        // FNV-1a.
        socket_path
            .bytes()
            .fold(base ^ 0xCBF2_9CE4_8422_2325, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3)
            })
    }

    async fn serve(driver: DefaultDriver, listener: UnixListener, faults: bool, mut rng: Rng) {
        let mut server = mesh_rpc::Server::new();
        let mut requests = server.add_service::<vmservice::Vm>();
        let server_driver = driver.clone();
        let accept_rng = Rng::new(rng.next_u64());
        driver
            .spawn("rpc-server", async move {
                if let Err(err) =
                    accept_connections(&server_driver, &server, listener, faults, accept_rng).await
                {
                    eprintln!("mock_openvmm: RPC server failed: {err:#}");
                    std::process::exit(1);
                }
            })
            .detach();
        // A worker that crashes at a random time, whatever it is doing.
        if faults && rng.chance(1, 100) {
            let delay = rng.millis(1, 20_000);
            let timer_driver = driver.clone();
            driver
                .spawn("background-crash", async move {
                    PolledTimer::new(&timer_driver).sleep(delay).await;
                    std::process::exit(CRASH_EXIT_CODE);
                })
                .detach();
        }

        let mock = Arc::new(Mock {
            driver: driver.clone(),
            faults,
            state: Mutex::new(MockState {
                rng,
                created: false,
                vm_state: VmState::Uninitialized,
                halted: false,
                halt_waiters: Vec::new(),
                resets: 0,
                reset_waiters: Vec::new(),
                ic_generation: 0,
                ic_connected: false,
                ic_waiters: Vec::new(),
                kvp: BTreeMap::new(),
                ip_info: HashMap::new(),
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

    /// Serves RPC connections. With faults, drops some connections at a
    /// random time, which fails any request in flight on them.
    async fn accept_connections(
        driver: &DefaultDriver,
        server: &mesh_rpc::Server,
        listener: UnixListener,
        faults: bool,
        mut rng: Rng,
    ) -> std::io::Result<()> {
        let mut listener = PolledSocket::new(driver, listener)?;
        let mut connections = FuturesUnordered::new();
        loop {
            let conn = futures::select! { // merge semantics
                r = listener.accept().fuse() => r,
                _ = connections.next() => continue,
            };
            let Ok(conn) = conn.and_then(|(conn, _)| PolledSocket::new(driver, conn)) else {
                continue;
            };
            let drop_after = (faults && rng.chance(2, 100)).then(|| rng.millis(1, 10_000));
            connections.push(async move {
                let serve = pin!(server.serve_connection(conn));
                let result = match drop_after {
                    Some(delay) => {
                        let mut timer = PolledTimer::new(driver);
                        let sleep = pin!(timer.sleep(delay));
                        match futures::future::select(serve, sleep).await {
                            futures::future::Either::Left((result, _)) => result,
                            futures::future::Either::Right(_) => {
                                eprintln!("mock_openvmm: dropping RPC connection");
                                Ok(())
                            }
                        }
                    }
                    None => serve.await,
                };
                if let Err(err) = result {
                    eprintln!("mock_openvmm: RPC connection failed: {err:#}");
                }
            });
        }
    }

    enum Fault {
        None,
        Delay(Duration),
        Fail,
        Drop,
        Hang,
        Crash,
        CrashAfterDispatch,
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
        /// Guest resets so far, as reported by `WaitGuestReset`.
        resets: u64,
        reset_waiters: Vec<(u64, Reply<vmservice::WaitGuestResetResponse>)>,
        /// Integration components connect together, so one flag models all.
        ic_generation: u64,
        ic_connected: bool,
        ic_waiters: Vec<(u64, Reply<vmservice::WaitIcStatusChangeResponse>)>,
        /// KVP items by pool and key.
        kvp: BTreeMap<i32, BTreeMap<String, vmservice::KvpItem>>,
        ip_info: HashMap<String, vmservice::KvpIpInfo>,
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
            self.set_ic_connected(false);
            for waiter in self.halt_waiters.drain(..) {
                waiter.send(Ok(()));
            }
        }

        fn set_ic_connected(&mut self, connected: bool) {
            if self.ic_connected == connected {
                return;
            }
            self.ic_connected = connected;
            self.ic_generation += 1;
            let response = self.ic_status();
            for (_, waiter) in self.ic_waiters.drain(..) {
                waiter.send(Ok(response.clone()));
            }
        }

        fn heartbeat(&self) -> vmservice::GetHeartbeatStatusResponse {
            let (status, application_state) = if self.ic_connected {
                (HeartbeatStatus::Ok, ApplicationState::Healthy)
            } else {
                (HeartbeatStatus::Disconnected, ApplicationState::Unknown)
            };
            vmservice::GetHeartbeatStatusResponse {
                status: status as i32,
                application_state: application_state as i32,
            }
        }

        fn ic_status(&self) -> vmservice::WaitIcStatusChangeResponse {
            vmservice::WaitIcStatusChangeResponse {
                generation: self.ic_generation,
                heartbeat: Some(self.heartbeat()),
                kvp_connected: self.ic_connected,
                shutdown_connected: self.ic_connected,
            }
        }

        fn guest_reset(&mut self) {
            self.resets += 1;
            self.set_ic_connected(false);
            let response = vmservice::WaitGuestResetResponse {
                reset_count: self.resets,
            };
            for (_, waiter) in self.reset_waiters.drain(..) {
                waiter.send(Ok(response.clone()));
            }
        }

        fn require_kvp(&self) -> Result<(), Status> {
            if self.created && self.ic_connected {
                Ok(())
            } else {
                Err(status(Code::FailedPrecondition, "KVP IC is not connected"))
            }
        }

        fn save(&mut self, request: &vmservice::SaveVmRequest) -> Result<String, Status> {
            if !self.created || !matches!(self.vm_state, VmState::Running | VmState::Paused) {
                return Err(status(Code::FailedPrecondition, "VM is not running"));
            }
            let snapshot_id = format!("mock-{:016x}", self.rng.next_u64());
            let dir = Path::new(&request.destination_dir);
            std::fs::create_dir_all(dir)
                .and_then(|()| std::fs::write(dir.join(MANIFEST), &snapshot_id))
                .map_err(|err| status(Code::Internal, format!("save failed: {err}")))?;
            self.vm_state = VmState::Paused;
            self.set_ic_connected(false);
            Ok(snapshot_id)
        }

        fn restore(&mut self, request: &vmservice::RestoreVmRequest) -> Result<String, Status> {
            if self.created {
                return Err(status(Code::FailedPrecondition, "VM already exists"));
            }
            let snapshot_id =
                std::fs::read_to_string(Path::new(&request.source_dir).join(MANIFEST))
                    .map_err(|err| status(Code::NotFound, format!("no snapshot: {err}")))?;
            self.created = true;
            self.vm_state = if request.resume {
                VmState::Running
            } else {
                VmState::Paused
            };
            serve_serial_ports(request.config.as_ref());
            Ok(snapshot_id)
        }
    }

    impl Mock {
        async fn handle(self: Arc<Self>, request: vmservice::Vm) {
            let long_poll = matches!(
                request,
                vmservice::Vm::WaitVm(..)
                    | vmservice::Vm::WaitGuestReset(..)
                    | vmservice::Vm::WaitIcStatusChange(..)
            );
            match self.pick_fault(long_poll) {
                Fault::None => {}
                Fault::Delay(delay) => {
                    PolledTimer::new(&self.driver).sleep(delay).await;
                }
                Fault::Fail => {
                    fail(request, Code::Internal, "injected failure");
                    return;
                }
                Fault::Drop => {
                    // The server answers a dropped reply with an error.
                    drop(request);
                    return;
                }
                Fault::Hang => {
                    self.state.lock().hung.push(Box::new(request));
                    return;
                }
                Fault::Crash => std::process::exit(CRASH_EXIT_CODE),
                Fault::CrashAfterDispatch => {
                    // The request takes effect, but its reply is not sent.
                    self.dispatch(request);
                    std::process::exit(CRASH_EXIT_CODE);
                }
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
                return match roll {
                    0..50 => Fault::Fail,
                    50..70 => Fault::Drop,
                    _ => Fault::None,
                };
            }
            match roll {
                0..20 => Fault::Crash,
                20..30 => Fault::CrashAfterDispatch,
                30..50 => Fault::Hang,
                50..250 => Fault::Fail,
                250..270 => Fault::Drop,
                270..320 => Fault::Delay(rng.millis(1000, 3000)),
                320..820 => Fault::Delay(rng.millis(20, 500)),
                820..3820 => Fault::Delay(rng.millis(1, 20)),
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
                    serve_serial_ports(request.config.as_ref());
                    reply.send(Ok(()));
                }
                Vm::RestoreVm(request, reply) => {
                    let result = state
                        .restore(&request)
                        .map(|snapshot_id| vmservice::RestoreVmResponse { snapshot_id });
                    reply.send(result);
                }
                Vm::SaveVm(request, reply) => {
                    let result = state
                        .save(&request)
                        .map(|snapshot_id| vmservice::SaveVmResponse { snapshot_id });
                    reply.send(result);
                }
                Vm::ResetVm((), reply) => {
                    let current = state.vm_state;
                    let result = state.transition(&[VmState::Running, VmState::Paused], current);
                    if result.is_ok() {
                        state.set_ic_connected(false);
                        if state.vm_state == VmState::Running {
                            self.boot_ics(&mut state);
                        }
                    }
                    reply.send(result);
                }
                Vm::ResumeVm((), reply) => {
                    let result =
                        state.transition(&[VmState::Paused, VmState::Running], VmState::Running);
                    if result.is_ok() {
                        self.boot_ics(&mut state);
                        if self.faults {
                            match state.rng.below(100) {
                                0..2 => {
                                    let delay = state.rng.millis(1, 1000);
                                    self.halt_after(delay, VmState::Halted);
                                }
                                2..4 => {
                                    let delay = state.rng.millis(1, 1000);
                                    self.reset_after(delay);
                                }
                                4 => self.reset_storm(&mut state),
                                5 => self.ic_storm(&mut state),
                                _ => {}
                            }
                        }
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
                Vm::WaitGuestReset(request, reply) => {
                    if state.resets > request.seen_count {
                        reply.send(Ok(vmservice::WaitGuestResetResponse {
                            reset_count: state.resets,
                        }));
                    } else {
                        state.reset_waiters.push((request.seen_count, reply));
                    }
                }
                Vm::WaitIcStatusChange(request, reply) => {
                    if state.ic_generation > request.seen_generation {
                        reply.send(Ok(state.ic_status()));
                    } else {
                        state.ic_waiters.push((request.seen_generation, reply));
                    }
                }
                Vm::GetHeartbeatStatus((), reply) => reply.send(Ok(state.heartbeat())),
                Vm::GetKvpStatus((), reply) => reply.send(Ok(vmservice::GetKvpStatusResponse {
                    connected: state.ic_connected,
                })),
                Vm::GetShutdownIcStatus((), reply) => {
                    reply.send(Ok(vmservice::GetShutdownIcStatusResponse {
                        connected: state.ic_connected,
                    }));
                }
                Vm::EnumerateKvp(request, reply) => {
                    let result = state.require_kvp().map(|()| {
                        let item = state
                            .kvp
                            .get(&request.pool)
                            .and_then(|pool| pool.values().nth(request.index as usize))
                            .cloned();
                        vmservice::EnumerateKvpResponse {
                            found: item.is_some(),
                            item,
                        }
                    });
                    reply.send(result);
                }
                Vm::SetKvp(request, reply) => {
                    let result = state.require_kvp().and_then(|()| {
                        let item = request
                            .item
                            .ok_or_else(|| status(Code::InvalidArgument, "missing item"))?;
                        state
                            .kvp
                            .entry(request.pool)
                            .or_default()
                            .insert(item.key.clone(), item);
                        Ok(())
                    });
                    reply.send(result);
                }
                Vm::DeleteKvp(request, reply) => {
                    let result = state.require_kvp().and_then(|()| {
                        state
                            .kvp
                            .get_mut(&request.pool)
                            .and_then(|pool| pool.remove(&request.key))
                            .map(drop)
                            .ok_or_else(|| status(Code::NotFound, "no such key"))
                    });
                    reply.send(result);
                }
                Vm::GetKvpIpInfo(request, reply) => {
                    let result = state.require_kvp().and_then(|()| {
                        let info = state
                            .ip_info
                            .get(&request.adapter_id)
                            .cloned()
                            .ok_or_else(|| status(Code::NotFound, "no such adapter"))?;
                        Ok(vmservice::GetKvpIpInfoResponse { info: Some(info) })
                    });
                    reply.send(result);
                }
                Vm::SetKvpIpInfo(request, reply) => {
                    let result = state.require_kvp().and_then(|()| {
                        let info = request
                            .info
                            .ok_or_else(|| status(Code::InvalidArgument, "missing info"))?;
                        state.ip_info.insert(request.adapter_id, info);
                        Ok(())
                    });
                    reply.send(result);
                }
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
            if ic && !state.ic_connected {
                reply.send(Err(status(
                    Code::FailedPrecondition,
                    "shutdown IC is not connected",
                )));
                return;
            }
            reply.send(Ok(()));
            let delay = if self.faults {
                state.rng.millis(1, 300)
            } else {
                Duration::ZERO
            };
            if ic && request.operation == Operation::Reboot as i32 {
                self.reset_after(delay);
                return;
            }
            // A guest can ignore the request.
            if self.faults && state.rng.chance(1, 100) {
                return;
            }
            self.halt_after(delay, VmState::Halted);
        }

        /// Connects the integration components once the guest has booted.
        fn boot_ics(self: &Arc<Self>, state: &mut MockState) {
            if !self.faults {
                state.set_ic_connected(true);
                return;
            }
            let delay = state.rng.millis(1, 200);
            let this = self.clone();
            self.driver
                .spawn("ic-connect", async move {
                    PolledTimer::new(&this.driver).sleep(delay).await;
                    let mut state = this.state.lock();
                    if state.created && state.vm_state == VmState::Running {
                        state.set_ic_connected(true);
                    }
                })
                .detach();
        }

        /// Simulates a guest-initiated reboot, which keeps the VM running.
        fn reset_after(self: &Arc<Self>, delay: Duration) {
            let this = self.clone();
            self.driver
                .spawn("guest-reset", async move {
                    PolledTimer::new(&this.driver).sleep(delay).await;
                    let mut state = this.state.lock();
                    if state.created && state.vm_state == VmState::Running {
                        state.guest_reset();
                        this.boot_ics(&mut state);
                    }
                })
                .detach();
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

        /// Simulates a guest that reboots many times in quick succession and
        /// sometimes halts at the end.
        fn reset_storm(self: &Arc<Self>, state: &mut MockState) {
            let mut rng = Rng::new(state.rng.next_u64());
            let this = self.clone();
            self.driver
                .spawn("reset-storm", async move {
                    let mut timer = PolledTimer::new(&this.driver);
                    for _ in 0..5 + rng.below(46) {
                        timer.sleep(rng.millis(0, 5)).await;
                        let mut state = this.state.lock();
                        if !state.created || state.vm_state != VmState::Running {
                            return;
                        }
                        state.guest_reset();
                    }
                    let mut state = this.state.lock();
                    if state.created && state.vm_state == VmState::Running {
                        if rng.chance(1, 4) {
                            state.halt(VmState::Halted);
                        } else {
                            this.boot_ics(&mut state);
                        }
                    }
                })
                .detach();
        }

        /// Simulates integration components that connect and disconnect many
        /// times in quick succession and end connected.
        fn ic_storm(self: &Arc<Self>, state: &mut MockState) {
            let mut rng = Rng::new(state.rng.next_u64());
            let this = self.clone();
            self.driver
                .spawn("ic-storm", async move {
                    let mut timer = PolledTimer::new(&this.driver);
                    for _ in 0..5 + rng.below(46) {
                        timer.sleep(rng.millis(0, 5)).await;
                        let mut state = this.state.lock();
                        if !state.created || state.vm_state != VmState::Running {
                            return;
                        }
                        let connected = !state.ic_connected;
                        state.set_ic_connected(connected);
                    }
                    let mut state = this.state.lock();
                    if state.created && state.vm_state == VmState::Running {
                        state.set_ic_connected(true);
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
            | Vm::ResetVm(_, reply)
            | Vm::SetKvp(_, reply)
            | Vm::DeleteKvp(_, reply)
            | Vm::SetKvpIpInfo(_, reply)
            | Vm::Quit(_, reply) => reject(reply, code, message),
            Vm::SaveVm(_, reply) => reject(reply, code, message),
            Vm::RestoreVm(_, reply) => reject(reply, code, message),
            Vm::CapabilitiesVm(_, reply) => reject(reply, code, message),
            Vm::PropertiesVm(_, reply) => reject(reply, code, message),
            Vm::ModifyResource(_, reply) => reject(reply, code, message),
            Vm::GetPcieRemovalStatus(_, reply) => reject(reply, code, message),
            Vm::WaitGuestReset(_, reply) => reject(reply, code, message),
            Vm::WaitIcStatusChange(_, reply) => reject(reply, code, message),
            Vm::GetHeartbeatStatus(_, reply) => reject(reply, code, message),
            Vm::GetKvpStatus(_, reply) => reject(reply, code, message),
            Vm::GetShutdownIcStatus(_, reply) => reject(reply, code, message),
            Vm::EnumerateKvp(_, reply) => reject(reply, code, message),
            Vm::GetKvpIpInfo(_, reply) => reject(reply, code, message),
        }
    }

    fn serve_serial_ports(config: Option<&vmservice::VmConfig>) {
        let ports = config
            .and_then(|config| config.serial_config.as_ref())
            .into_iter()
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
