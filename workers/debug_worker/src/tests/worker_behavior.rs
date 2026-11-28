// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use mesh::rpc::RpcSend;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

struct RunningWorker {
    control: Option<mesh::Sender<WorkerRpc<DebuggerParameters<TcpListener>>>>,
    thread: Option<JoinHandle<anyhow::Result<()>>>,
    address: SocketAddr,
    vm: VmFixture,
}

impl RunningWorker {
    fn new(architecture: Architecture) -> Self {
        let mut vm = VmFixture::new(architecture, true);
        let (req_chan, vp_count) = vm.proxy.take().unwrap().into_params();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let architecture = match architecture {
            Architecture::X86_64 => debug_worker_defs::TargetArch::X86_64,
            Architecture::I8086 => debug_worker_defs::TargetArch::I8086,
            Architecture::Aarch64 => debug_worker_defs::TargetArch::Aarch64,
        };
        let parameters = DebuggerParameters {
            listener,
            req_chan,
            vp_count,
            target_arch: architecture,
        };
        let (control, receive) = mesh::channel();
        let thread = std::thread::spawn(move || DebuggerWorker::new(parameters)?.run(receive));
        Self {
            control: Some(control),
            thread: Some(thread),
            address,
            vm,
        }
    }

    fn connect(&self) -> RspClient {
        let socket = TcpStream::connect_timeout(&self.address, Duration::from_secs(3)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert!(matches!(event(&self.vm.observed), Observed::Attach));
        let initial = event(&self.vm.observed);
        match initial {
            Observed::InitialResume => {}
            Observed::Resume(response) => response.send(DebugStopReason::Break),
            other => panic!("missing initial resume: {other:?}"),
        }
        assert!(matches!(event(&self.vm.observed), Observed::Break));
        RspClient(socket)
    }

    fn restart(&mut self) {
        let parameters = block_on(
            self.control
                .as_ref()
                .unwrap()
                .call_failable(WorkerRpc::Restart, ()),
        )
        .unwrap();
        self.thread.take().unwrap().join().unwrap().unwrap();
        let (control, receive) = mesh::channel();
        self.thread = Some(std::thread::spawn(move || {
            DebuggerWorker::restart(parameters)?.run(receive)
        }));
        self.control = Some(control);
    }

    fn resume(&self) -> mesh::OneshotSender<DebugStopReason> {
        for vp in 0..2 {
            let Observed::Debug(index, _) = event(&self.vm.observed) else {
                panic!("missing debug configuration")
            };
            assert_eq!(index, vp);
        }
        let Observed::Resume(response) = event(&self.vm.observed) else {
            panic!("missing resume response")
        };
        response
    }
}

impl Drop for RunningWorker {
    fn drop(&mut self) {
        if let Some(control) = self.control.take() {
            control.send(WorkerRpc::Stop);
        }
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap().unwrap();
        }
    }
}

struct RspClient(TcpStream);

impl RspClient {
    fn send(&mut self, command: &[u8]) {
        let checksum = command
            .iter()
            .fold(0u8, |sum, byte| sum.wrapping_add(*byte));
        self.0.write_all(b"$").unwrap();
        self.0.write_all(command).unwrap();
        write!(&mut self.0, "#{checksum:02x}").unwrap();
    }

    fn receive(&mut self) -> Vec<u8> {
        let mut byte = [0];
        loop {
            self.0.read_exact(&mut byte).unwrap();
            if byte[0] == b'$' {
                break;
            }
            assert!(matches!(byte[0], b'+' | b'-'), "unexpected RSP prefix");
        }
        let mut payload = Vec::new();
        loop {
            self.0.read_exact(&mut byte).unwrap();
            if byte[0] == b'#' {
                break;
            }
            payload.push(byte[0]);
        }
        let mut checksum = [0; 2];
        self.0.read_exact(&mut checksum).unwrap();
        let received = u8::from_str_radix(std::str::from_utf8(&checksum).unwrap(), 16).unwrap();
        assert_eq!(
            received,
            payload
                .iter()
                .fold(0u8, |sum, byte| sum.wrapping_add(*byte))
        );
        self.0.write_all(b"+").unwrap();
        payload
    }

    fn command(&mut self, command: &[u8]) -> Vec<u8> {
        tracing::debug!(command = %String::from_utf8_lossy(command), "sending RSP command");
        self.send(command);
        self.receive()
    }
}

// Test: Connect real RSP clients to each architecture's worker, enumerate threads,
//       read guest memory, and disconnect before another client attaches.
// Expected: Negotiation and replies are valid packets, guest RPC addresses are
//       preserved, and a disconnected session does not disable the listener.
#[test_with_tracing::test]
fn workers_serve_rsp_requests_and_accept_reconnections_for_all_architectures() {
    for architecture in [
        Architecture::X86_64,
        Architecture::I8086,
        Architecture::Aarch64,
    ] {
        let worker = RunningWorker::new(architecture);
        for _ in 0..2 {
            let mut client = worker.connect();
            let supported = client.command(b"qSupported:xmlRegisters=i386");
            assert!(
                std::str::from_utf8(&supported)
                    .unwrap()
                    .contains("PacketSize")
            );
            let threads = String::from_utf8(client.command(b"qfThreadInfo")).unwrap();
            let ids: Vec<_> = threads
                .strip_prefix('m')
                .unwrap()
                .split(',')
                .map(|id| usize::from_str_radix(id, 16).unwrap())
                .collect();
            assert_eq!(ids, [1, 2]);
            assert_eq!(client.command(b"qsThreadInfo"), b"l");
            assert_eq!(client.command(b"Hg2"), b"OK");
            assert_eq!(client.command(b"m1234,4"), b"00010203");
            assert!(matches!(
                event(&worker.vm.observed),
                Observed::Read(GuestAddress::Gva { vp: 1, gva: 0x1234 }, 4)
            ));
            assert_eq!(client.command(b"D"), b"OK");
        }
    }
}

fn signal(reply: &[u8]) -> u8 {
    assert!(matches!(reply[0], b'T' | b'S'));
    u8::from_str_radix(std::str::from_utf8(&reply[1..3]).unwrap(), 16).unwrap()
}

fn assert_closed(stream: &mut TcpStream) {
    match stream.read(&mut [0]) {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("expected the worker to close the connection, got {other:?}"),
    }
}

// Test: Resume guest execution and report each externally supported VM stop reason.
// Expected: RSP stop signals, watch addresses and thread IDs match the VM event;
//       reset and power-off produce distinct process-exit statuses.
#[test_with_tracing::test]
fn vm_stop_reasons_translate_to_rsp_signals_watchpoints_and_exits() {
    use vmm_core_defs::debug_rpc::{BreakpointSize, HardwareBreakpoint};
    let cases = [
        (DebugStopReason::Break, b"S02".as_slice()),
        (DebugStopReason::Watchdog, b"S06".as_slice()),
        (
            DebugStopReason::TripleFault { vp: 1 },
            b"T0bthread:02;".as_slice(),
        ),
        (
            DebugStopReason::SingleStep { vp: 1 },
            b"T05thread:02;".as_slice(),
        ),
        (
            DebugStopReason::HwBreakpoint {
                vp: 1,
                breakpoint: HardwareBreakpoint {
                    address: 0x1234,
                    ty: BreakpointType::Execute,
                    size: BreakpointSize::Byte,
                },
            },
            b"T05thread:02;hwbreak:;".as_slice(),
        ),
        (
            DebugStopReason::HwBreakpoint {
                vp: 1,
                breakpoint: HardwareBreakpoint {
                    address: 0x1234,
                    ty: BreakpointType::Write,
                    size: BreakpointSize::Byte,
                },
            },
            b"T05thread:02;watch:1234;".as_slice(),
        ),
        (
            DebugStopReason::HwBreakpoint {
                vp: 1,
                breakpoint: HardwareBreakpoint {
                    address: 0x1234,
                    ty: BreakpointType::ReadOrWrite,
                    size: BreakpointSize::Byte,
                },
            },
            b"T05thread:02;awatch:1234;".as_slice(),
        ),
        (
            DebugStopReason::HwBreakpoint {
                vp: 1,
                breakpoint: HardwareBreakpoint {
                    address: 0x1234,
                    ty: BreakpointType::Invalid,
                    size: BreakpointSize::Byte,
                },
            },
            b"S02".as_slice(),
        ),
    ];
    let worker = RunningWorker::new(Architecture::X86_64);
    let mut client = worker.connect();
    for (reason, expected) in cases {
        client.send(b"vCont;c");
        worker.resume().send(reason);
        let reply = client.receive();
        assert_eq!(reply, expected);
    }
    assert_eq!(client.command(b"D"), b"OK");
    for (reason, expected) in [
        (DebugStopReason::PowerOff, b"W00"),
        (DebugStopReason::Reset, b"W01"),
    ] {
        let mut client = worker.connect();
        client.send(b"vCont;c");
        worker.resume().send(reason);
        assert_eq!(client.receive(), expected);
    }
}

// Test: Interrupt a running guest and report a breakpoint address too wide for
//       the early-boot target.
// Expected: Control-C requests a VM break and reports SIGINT; an unrepresentable
//       address also reports SIGINT rather than truncating the breakpoint.
#[test_with_tracing::test]
fn running_control_c_and_out_of_range_breakpoint_addresses_report_sigint() {
    use vmm_core_defs::debug_rpc::{BreakpointSize, HardwareBreakpoint};
    let worker = RunningWorker::new(Architecture::I8086);
    let mut client = worker.connect();
    client.send(b"vCont;c");
    let pending = worker.resume();
    client.0.write_all(&[3]).unwrap();
    assert!(matches!(event(&worker.vm.observed), Observed::Break));
    assert_eq!(signal(&client.receive()), 2);
    drop(pending);
    client.send(b"vCont;c");
    worker.resume().send(DebugStopReason::HwBreakpoint {
        vp: 0,
        breakpoint: HardwareBreakpoint {
            address: 1 << 40,
            ty: BreakpointType::Execute,
            size: BreakpointSize::Byte,
        },
    });
    assert_eq!(signal(&client.receive()), 2);
}

// Test: Restart each architecture's worker while listening and while connected.
// Expected: The listening address and register architecture survive, connected
//       clients are disconnected, and a new client can use the listener.
#[test_with_tracing::test]
fn worker_restart_preserves_listener_and_architecture_and_disconnects_old_clients() {
    for (architecture, register_bytes) in [
        (Architecture::X86_64, 608),
        (Architecture::I8086, 308),
        (Architecture::Aarch64, 788),
    ] {
        let mut worker = RunningWorker::new(architecture);
        worker.restart();
        let mut old = worker.connect();
        assert_eq!(old.command(b"g").len(), register_bytes * 2);
        assert!(matches!(event(&worker.vm.observed), Observed::Get(0)));
        worker.restart();
        assert_closed(&mut old.0);
        let mut client = worker.connect();
        assert_eq!(client.command(b"g").len(), register_bytes * 2);
        assert!(matches!(event(&worker.vm.observed), Observed::Get(0)));
        assert_eq!(client.command(b"D"), b"OK");
    }
}

// Test: Lose the VM's initial-break response, then lose a running stop response.
// Expected: Each affected client sees EOF and the worker accepts a fresh
//       debugging session instead of terminating its listener.
#[test_with_tracing::test]
fn closed_vm_stop_channels_disconnect_only_the_affected_session() {
    let worker = RunningWorker::new(Architecture::X86_64);
    worker.vm.faults.store(32, Ordering::SeqCst);
    let mut client = worker.connect();
    assert_eq!(client.0.read(&mut [0]).unwrap(), 0);
    worker.vm.faults.store(0, Ordering::SeqCst);
    let mut client = worker.connect();
    client.send(b"vCont;c");
    drop(worker.resume());
    let mut tail = Vec::new();
    client.0.read_to_end(&mut tail).unwrap();
    assert!(!tail.contains(&b'$'));
    let mut client = worker.connect();
    assert_eq!(client.command(b"qsThreadInfo"), b"l");
}

// Test: Kill a debugging session and close the worker's control channel.
// Expected: Kill closes only its client; closing the control channel then
//       terminates the worker cleanly without requiring a Stop RPC.
#[test_with_tracing::test]
fn kill_and_control_channel_closure_release_worker_connections() {
    let mut worker = RunningWorker::new(Architecture::X86_64);
    let mut client = worker.connect();
    client.send(b"k");
    let mut tail = Vec::new();
    client.0.read_to_end(&mut tail).unwrap();
    assert!(!tail.contains(&b'$'));
    let mut next = worker.connect();
    assert_eq!(next.command(b"qsThreadInfo"), b"l");
    drop(worker.control.take());
    worker.thread.take().unwrap().join().unwrap().unwrap();
    assert_closed(&mut next.0);
}

// Test: Remove one RSP breakpoint, step a selected thread, then remove the
//       remaining breakpoint and reconnect before continuing.
// Expected: VM resume requests retain only the active breakpoint and selected
//       step action; the explicitly cleaned-up session leaves neither behind.
#[test_with_tracing::test]
fn rsp_breakpoint_removal_and_thread_actions_survive_session_turnover() {
    let worker = RunningWorker::new(Architecture::X86_64);
    let mut client = worker.connect();
    assert_eq!(client.command(b"Z1,100,1"), b"OK");
    assert_eq!(client.command(b"Z1,200,1"), b"OK");
    assert_eq!(client.command(b"z1,100,1"), b"OK");
    client.send(b"vCont;s:2;c:1");
    for vp in 0..2 {
        let Observed::Debug(index, state) = event(&worker.vm.observed) else {
            panic!("missing debug configuration")
        };
        assert_eq!(index, vp);
        assert_eq!(state.single_step, vp == 1);
        assert_eq!(
            state.breakpoints,
            [
                None,
                Some(vmm_core_defs::debug_rpc::HardwareBreakpoint {
                    address: 0x200,
                    ty: BreakpointType::Execute,
                    size: vmm_core_defs::debug_rpc::BreakpointSize::Byte,
                }),
                None,
                None,
            ]
        );
    }
    let Observed::Resume(response) = event(&worker.vm.observed) else {
        panic!("missing resume response")
    };
    response.send(DebugStopReason::SingleStep { vp: 1 });
    assert_eq!(client.receive(), b"T05thread:02;");
    assert_eq!(client.command(b"z1,200,1"), b"OK");
    assert_eq!(client.command(b"D"), b"OK");

    let mut client = worker.connect();
    client.send(b"vCont;c");
    for vp in 0..2 {
        let Observed::Debug(index, state) = event(&worker.vm.observed) else {
            panic!("missing clean debug configuration")
        };
        assert_eq!(index, vp);
        assert!(!state.single_step);
        assert!(state.breakpoints.into_iter().all(|slot| slot.is_none()));
    }
    let Observed::Resume(response) = event(&worker.vm.observed) else {
        panic!("missing clean resume response")
    };
    response.send(DebugStopReason::Break);
    assert_eq!(signal(&client.receive()), 2);
    assert_eq!(client.command(b"D"), b"OK");
}

// Test: Send a corrupt RSP write, reconnect, then inject a backend read failure
//       and retry memory operations for different threads on that connection.
// Expected: Only the corrupt session closes, without a VM write; an IO failure
//       yields E79, and later requests retain their VP, address and full payload.
#[test_with_tracing::test]
fn rsp_rejected_packets_and_backend_errors_preserve_request_correlation() {
    let worker = RunningWorker::new(Architecture::X86_64);
    let mut client = worker.connect();
    client.0.write_all(b"$M1234,4:deadbeef#00").unwrap();
    assert_closed(&mut client.0);
    let mut client = worker.connect();
    assert_eq!(client.command(b"Hg2"), b"OK");
    worker.vm.faults.store(4, Ordering::SeqCst);
    assert_eq!(client.command(b"m1234,4"), b"E79");
    assert!(matches!(
        event(&worker.vm.observed),
        Observed::Read(GuestAddress::Gva { vp: 1, gva: 0x1234 }, 4)
    ));
    worker.vm.faults.store(0, Ordering::SeqCst);
    assert_eq!(client.command(b"m5678,4"), b"00010203");
    assert!(matches!(
        event(&worker.vm.observed),
        Observed::Read(GuestAddress::Gva { vp: 1, gva: 0x5678 }, 4)
    ));
    assert_eq!(client.command(b"Hg1"), b"OK");
    assert_eq!(client.command(b"M9abc,4:deadbeef"), b"OK");
    let Observed::Write(GuestAddress::Gva { vp: 0, gva: 0x9abc }, bytes) =
        event(&worker.vm.observed)
    else {
        panic!("wrong memory write request")
    };
    assert_eq!(bytes, [0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(client.command(b"D"), b"OK");
}
