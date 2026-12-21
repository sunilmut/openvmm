// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! End-to-end GDB RSP TCP worker, stop reason, restart, and session tests.

use super::*;
use mesh::rpc::RpcSend;
use std::io::Read;
use std::io::Write;
use std::net::SocketAddr;
use std::net::TcpStream;
use vmm_core_defs::debug_rpc::BreakpointSize;
use vmm_core_defs::debug_rpc::HardwareBreakpoint;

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
        let arch = match architecture {
            Architecture::X86_64 => debug_worker_defs::TargetArch::X86_64,
            Architecture::I8086 => debug_worker_defs::TargetArch::I8086,
            Architecture::Aarch64 => debug_worker_defs::TargetArch::Aarch64,
        };
        let parameters = DebuggerParameters {
            listener,
            req_chan,
            vp_count,
            target_arch: arch,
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
        match event(&self.vm.observed) {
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
                panic!("missing debug configuration");
            };
            assert_eq!(index, vp);
        }
        let Observed::Resume(response) = event(&self.vm.observed) else {
            panic!("missing resume response");
        };
        response
    }

    fn resume_expecting(
        &self,
        steps: [bool; 2],
        breakpoints: [Option<HardwareBreakpoint>; 4],
    ) -> mesh::OneshotSender<DebugStopReason> {
        for (vp, expected_step) in steps.into_iter().enumerate() {
            let Observed::Debug(index, state) = event(&self.vm.observed) else {
                panic!("missing debug configuration");
            };
            assert_eq!(index, vp as u32);
            assert_eq!(state.single_step, expected_step);
            assert_eq!(state.breakpoints, breakpoints);
        }
        let Observed::Resume(response) = event(&self.vm.observed) else {
            panic!("missing resume response");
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
        let checksum = command.iter().fold(0u8, |sum, b| sum.wrapping_add(*b));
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
            payload.iter().fold(0u8, |s, b| s.wrapping_add(*b))
        );
        self.0.write_all(b"+").unwrap();
        payload
    }

    fn command(&mut self, command: &[u8]) -> Vec<u8> {
        self.send(command);
        self.receive()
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
        other => panic!("expected worker to close connection, got {other:?}"),
    }
}

fn stop_reason_cases() -> Vec<(DebugStopReason, &'static [u8])> {
    let bp = |ty| HardwareBreakpoint {
        address: 0x1234,
        ty,
        size: BreakpointSize::Byte,
    };
    vec![
        (DebugStopReason::Break, b"S02"),
        (DebugStopReason::Watchdog, b"S06"),
        (DebugStopReason::TripleFault { vp: 1 }, b"T0bthread:02;"),
        (DebugStopReason::SingleStep { vp: 1 }, b"T05thread:02;"),
        (
            DebugStopReason::HwBreakpoint {
                vp: 1,
                breakpoint: bp(BreakpointType::Execute),
            },
            b"T05thread:02;hwbreak:;",
        ),
        (
            DebugStopReason::HwBreakpoint {
                vp: 1,
                breakpoint: bp(BreakpointType::Write),
            },
            b"T05thread:02;watch:1234;",
        ),
        (
            DebugStopReason::HwBreakpoint {
                vp: 1,
                breakpoint: bp(BreakpointType::ReadOrWrite),
            },
            b"T05thread:02;awatch:1234;",
        ),
        (
            DebugStopReason::HwBreakpoint {
                vp: 1,
                breakpoint: bp(BreakpointType::Invalid),
            },
            b"S02",
        ),
    ]
}

fn verify_rsp_session(worker: &RunningWorker) {
    let mut client = worker.connect();
    let supported = String::from_utf8(client.command(b"qSupported:xmlRegisters=i386")).unwrap();
    assert!(supported.contains("PacketSize"));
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

// Test: Connect RSP clients to each architecture, read memory, and reconnect.
// Expected: Framing, thread IDs, and memory reads hold across reconnections.
#[test]
fn workers_serve_rsp_requests_and_accept_reconnections_for_all_architectures() {
    for arch in [
        Architecture::X86_64,
        Architecture::I8086,
        Architecture::Aarch64,
    ] {
        let worker = RunningWorker::new(arch);
        verify_rsp_session(&worker);
        verify_rsp_session(&worker);
    }
}

// Test: Deliver every supported VM stop reason and exit status over RSP.
// Expected: Signals, watchpoint reports, and W00/W01 exit codes match.
#[test]
fn vm_stop_reasons_translate_to_rsp_signals_watchpoints_and_exits() {
    let worker = RunningWorker::new(Architecture::X86_64);
    let mut client = worker.connect();
    for (reason, expected) in stop_reason_cases() {
        client.send(b"vCont;c");
        worker.resume().send(reason);
        assert_eq!(client.receive(), expected);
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

// Test: Send Ctrl-C while running and deliver an oversized i8086 breakpoint.
// Expected: Both cases request/report SIGINT without truncating addresses.
#[test]
fn running_control_c_and_out_of_range_breakpoint_addresses_report_sigint() {
    let worker = RunningWorker::new(Architecture::I8086);
    let mut client = worker.connect();
    client.send(b"vCont;c");
    let pending = worker.resume();
    client.0.write_all(&[3]).unwrap();
    assert!(matches!(event(&worker.vm.observed), Observed::Break));
    assert_eq!(signal(&client.receive()), 2);
    drop(pending);
    client.send(b"vCont;c");
    let bp = HardwareBreakpoint {
        address: 1 << 40,
        ty: BreakpointType::Execute,
        size: BreakpointSize::Byte,
    };
    worker.resume().send(DebugStopReason::HwBreakpoint {
        vp: 0,
        breakpoint: bp,
    });
    assert_eq!(signal(&client.receive()), 2);
}

// Test: Restart each architecture worker while idle and while connected.
// Expected: Listener and arch persist, old clients close, new ones work.
#[test]
fn worker_restart_preserves_listener_and_architecture_and_disconnects_old_clients() {
    for (arch, reg_bytes) in [
        (Architecture::X86_64, 608),
        (Architecture::I8086, 308),
        (Architecture::Aarch64, 788),
    ] {
        let mut worker = RunningWorker::new(arch);
        worker.restart();
        let mut old = worker.connect();
        assert_eq!(old.command(b"g").len(), reg_bytes * 2);
        assert!(matches!(event(&worker.vm.observed), Observed::Get(0)));
        worker.restart();
        assert_closed(&mut old.0);
        let mut client = worker.connect();
        assert_eq!(client.command(b"g").len(), reg_bytes * 2);
        assert!(matches!(event(&worker.vm.observed), Observed::Get(0)));
        assert_eq!(client.command(b"D"), b"OK");
    }
}

// Test: Drop the VM initial-break and running stop response channels.
// Expected: Affected sessions see EOF while the listener accepts fresh ones.
#[test]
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

// Test: Send RSP kill and then drop the worker control channel.
// Expected: Kill drops only its client; control drop exits worker cleanly.
#[test]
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

// Test: Add/remove RSP breakpoints, step a thread, clean up, and reconnect.
// Expected: Resume carries only active breakpoints/steps; cleanup clears both.
#[test]
fn rsp_breakpoint_removal_and_thread_actions_survive_session_turnover() {
    let worker = RunningWorker::new(Architecture::X86_64);
    let mut client = worker.connect();
    assert_eq!(client.command(b"Z1,100,1"), b"OK");
    assert_eq!(client.command(b"Z1,200,1"), b"OK");
    assert_eq!(client.command(b"z1,100,1"), b"OK");
    client.send(b"vCont;s:2;c:1");
    let bp = HardwareBreakpoint {
        address: 0x200,
        ty: BreakpointType::Execute,
        size: BreakpointSize::Byte,
    };
    worker
        .resume_expecting([false, true], [None, Some(bp), None, None])
        .send(DebugStopReason::SingleStep { vp: 1 });
    assert_eq!(client.receive(), b"T05thread:02;");
    assert_eq!(client.command(b"z1,200,1"), b"OK");
    assert_eq!(client.command(b"D"), b"OK");
    let mut next = worker.connect();
    next.send(b"vCont;c");
    worker
        .resume_expecting([false, false], [None, None, None, None])
        .send(DebugStopReason::Break);
    assert_eq!(signal(&next.receive()), 2);
    assert_eq!(next.command(b"D"), b"OK");
}

// Test: Send a bad-checksum RSP write, reconnect, inject a read error, retry.
// Expected: Bad packet closes client; read error yields E79; retries work.
#[test]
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
    assert!(matches!(
        event(&worker.vm.observed),
        Observed::Write(GuestAddress::Gva { vp: 0, gva: 0x9abc }, b) if b == [0xde, 0xad, 0xbe, 0xef]
    ));
    assert_eq!(client.command(b"D"), b"OK");
}
