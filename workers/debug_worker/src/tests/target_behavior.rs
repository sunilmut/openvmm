// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! GDB target memory, error, breakpoint, watchpoint, and target XML tests.

use super::*;
use crate::gdb::arch::x86::X86_64_QEMU;
use crate::gdb::arch::x86::reg::X86_64CoreRegs;
use crate::gdb::arch::x86::reg::id::X86_64CoreRegId;
use crate::gdb::targets::VmTarget;
use gdbstub::common::Tid;
use gdbstub::target::TargetError;
use gdbstub::target::ext::base::multithread::MultiThreadBase;
use gdbstub::target::ext::base::multithread::MultiThreadResume;
use gdbstub::target::ext::base::multithread::MultiThreadSingleStep;
use gdbstub::target::ext::base::single_register_access::SingleRegisterAccess;
use gdbstub::target::ext::breakpoints::HwBreakpoint;
use gdbstub::target::ext::breakpoints::HwWatchpoint;
use gdbstub::target::ext::target_description_xml_override::TargetDescriptionXmlOverride;
use vmm_core_defs::debug_rpc::BreakpointSize;
use vmm_core_defs::debug_rpc::HardwareBreakpoint;

fn resume_events(
    events: &Receiver<Observed>,
    steps: [bool; 2],
    breakpoints: &[HardwareBreakpoint],
) -> mesh::OneshotSender<DebugStopReason> {
    for (vp, expected_step) in steps.into_iter().enumerate() {
        let Observed::Debug(index, state) = event(events) else {
            panic!("missing debug state");
        };
        assert_eq!(index, vp as u32);
        assert_eq!(state.single_step, expected_step);
        assert_eq!(
            state.breakpoints.into_iter().flatten().collect::<Vec<_>>(),
            breakpoints
        );
    }
    let Observed::Resume(response) = event(events) else {
        panic!("missing resume request");
    };
    response
}

fn read_annex_chunked(target: &VmTarget<'_, X86_64_QEMU>, annex: &[u8]) -> String {
    let mut bytes = Vec::new();
    loop {
        let mut buffer = [0xcc; 17];
        let count = target
            .target_description_xml(annex, bytes.len() as u64, 13, &mut buffer)
            .success();
        assert!(count <= 13);
        assert!(buffer[count..].iter().all(|b| *b == 0xcc));
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    String::from_utf8(bytes).unwrap()
}

fn assert_read_event(events: &Receiver<Observed>, vp: u32, gva: u64, len: usize) {
    assert!(matches!(
        event(events),
        Observed::Read(GuestAddress::Gva { vp: v, gva: a }, l) if v == vp && a == gva && l == len
    ));
}

fn assert_io_err<T>(res: Result<T, TargetError<anyhow::Error>>) {
    assert!(matches!(res, Err(TargetError::Io(_))));
}

fn assert_fatal_err<T>(res: Result<T, TargetError<anyhow::Error>>) {
    assert!(matches!(res, Err(TargetError::Fatal(_))));
}

// Test: Read and write guest virtual memory including short-buffer failures.
// Expected: Addresses/payloads match, short reads keep output, retries work.
#[test]
fn memory_access_routes_addresses_payloads_and_short_buffer_errors() {
    let mut fixture = VmFixture::new(Architecture::X86_64, false);
    let mut target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
    let mut bytes = [0xcc; 17];
    target
        .read_addrs(0x1234, &mut bytes, Tid::new(2).unwrap())
        .success();
    assert_eq!(bytes, std::array::from_fn(|i| i as u8));
    assert_read_event(&fixture.observed, 1, 0x1234, 17);
    target
        .write_addrs(0x5678, b"debug bytes", Tid::new(1).unwrap())
        .success();
    assert!(matches!(
        event(&fixture.observed),
        Observed::Write(GuestAddress::Gva { vp: 0, gva: 0x5678 }, d) if d == b"debug bytes"
    ));
    fixture.faults.store(16, Ordering::SeqCst);
    let mut short = [0xcc; 4];
    assert_io_err(target.read_addrs(1, &mut short, Tid::new(1).unwrap()));
    assert_eq!(short, [0xcc; 4]);
    assert_read_event(&fixture.observed, 0, 1, 4);
    fixture.faults.store(0, Ordering::SeqCst);
    target
        .read_addrs(0x4321, &mut short, Tid::new(2).unwrap())
        .success();
    assert_eq!(short, [0, 1, 2, 3]);
    assert_read_event(&fixture.observed, 1, 0x4321, 4);
}

fn trigger_register_faults(fixture: &mut VmFixture) {
    let mut target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
    let tid = Tid::new(1).unwrap();
    fixture.faults.store(1, Ordering::SeqCst);
    assert_io_err(target.read_registers(&mut X86_64CoreRegs::default(), tid));
    assert_io_err(target.write_registers(&X86_64CoreRegs::default(), tid));
    assert_io_err(target.read_register(tid, X86_64CoreRegId::Efer, &mut [0; 8]));
    assert_io_err(target.write_register(tid, X86_64CoreRegId::Rip, &[0; 8]));
    fixture.faults.store(2, Ordering::SeqCst);
    assert_io_err(target.write_registers(&X86_64CoreRegs::default(), tid));
    assert_io_err(target.write_register(tid, X86_64CoreRegId::Rip, &[0; 8]));
    for _ in 0..4 {
        assert!(matches!(event(&fixture.observed), Observed::Get(0)));
    }
    for _ in 0..2 {
        assert!(matches!(event(&fixture.observed), Observed::Get(0)));
        assert!(matches!(event(&fixture.observed), Observed::Set(0, _)));
    }
}

// Test: Inject VM RPC failures into register and memory operations.
// Expected: Backend failures become TargetError::Io and valid retries succeed.
#[test]
fn backend_rpc_failures_surface_as_io_errors_and_recover() {
    let mut fixture = VmFixture::new(Architecture::X86_64, false);
    trigger_register_faults(&mut fixture);
    let mut target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
    let tid = Tid::new(1).unwrap();
    fixture.faults.store(4, Ordering::SeqCst);
    assert_io_err(target.read_addrs(0, &mut [0; 1], tid));
    assert_read_event(&fixture.observed, 0, 0, 1);
    fixture.faults.store(8, Ordering::SeqCst);
    assert_io_err(target.write_addrs(0, &[1], tid));
    assert!(
        matches!(event(&fixture.observed), Observed::Write(GuestAddress::Gva { vp: 0, gva: 0 }, b) if b == [1])
    );
    fixture.faults.store(0, Ordering::SeqCst);
    let mut bytes = [0xcc; 8];
    let len = target
        .read_register(Tid::new(2).unwrap(), X86_64CoreRegId::Efer, &mut bytes)
        .success();
    assert_eq!((len, bytes), (8, 0xd01u64.to_le_bytes()));
}

// Test: Pass out-of-range thread IDs to register, memory, and resume APIs.
// Expected: All reject with Fatal/error and emit zero backend VM requests.
#[test]
fn invalid_thread_ids_fail_fatally_without_backend_requests() {
    let mut fixture = VmFixture::new(Architecture::X86_64, false);
    let mut target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
    let bad = Tid::new(3).unwrap();
    assert_fatal_err(target.read_registers(&mut X86_64CoreRegs::default(), bad));
    assert_fatal_err(target.write_registers(&X86_64CoreRegs::default(), bad));
    assert_fatal_err(target.read_register(bad, X86_64CoreRegId::Rip, &mut [0; 8]));
    assert_fatal_err(target.write_register(bad, X86_64CoreRegId::Rip, &[0; 8]));
    assert_fatal_err(target.read_addrs(0, &mut [0; 1], bad));
    assert_fatal_err(target.write_addrs(0, &[1], bad));
    assert!(target.set_resume_action_continue(bad, None).is_err());
    assert!(target.set_resume_action_step(bad, None).is_err());
    assert!(matches!(
        fixture.observed.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
}

fn exec_bp(address: u64) -> HardwareBreakpoint {
    HardwareBreakpoint {
        address,
        ty: BreakpointType::Execute,
        size: BreakpointSize::Byte,
    }
}

fn resume_and_expect_stop(
    target: &mut VmTarget<'_, X86_64_QEMU>,
    observed: &Receiver<Observed>,
    steps: [bool; 2],
    bps: &[HardwareBreakpoint],
    reason: DebugStopReason,
) -> DebugStopReason {
    target.resume().unwrap();
    resume_events(observed, steps, bps).send(reason);
    block_on(target.take_stop_chan().unwrap()).unwrap()
}

fn fill_and_replace_breakpoints(target: &mut VmTarget<'_, X86_64_QEMU>) -> [HardwareBreakpoint; 4] {
    for address in 0x100..0x104 {
        assert!(target.add_hw_breakpoint(address, 1).success());
    }
    assert!(!target.add_hw_breakpoint(0x200, 1).success());
    assert!(!target.remove_hw_breakpoint(0x999, 1).success());
    assert!(target.remove_hw_breakpoint(0x101, 1).success());
    assert!(target.add_hw_breakpoint(0x200, 1).success());
    [0x100, 0x200, 0x102, 0x103].map(exec_bp)
}

// Test: Fill breakpoint slots, replace one, and resume with per-thread steps.
// Expected: Capacity/removal results hold and SetDebugState matches actions.
#[test]
fn breakpoint_capacity_and_step_actions_are_visible_in_resume_requests() {
    let mut fixture = VmFixture::new(Architecture::X86_64, false);
    let mut target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
    let mut tids = Vec::new();
    target
        .list_active_threads(&mut |t| tids.push(t.get()))
        .unwrap();
    assert_eq!(tids, [1, 2]);
    let bps = fill_and_replace_breakpoints(&mut target);
    let (t1, t2) = (Tid::new(1).unwrap(), Tid::new(2).unwrap());
    target.set_resume_action_step(t2, None).unwrap();
    target.set_resume_action_continue(t1, None).unwrap();
    let s1 = resume_and_expect_stop(
        &mut target,
        &fixture.observed,
        [false, true],
        &bps,
        DebugStopReason::Break,
    );
    assert!(matches!(s1, DebugStopReason::Break));
    target.clear_resume_actions().unwrap();
    let s2 = resume_and_expect_stop(
        &mut target,
        &fixture.observed,
        [false, false],
        &bps,
        DebugStopReason::Reset,
    );
    assert!(matches!(s2, DebugStopReason::Reset));
}

const WATCH_KINDS: &[(WatchKind, BreakpointType)] = &[
    (WatchKind::Read, BreakpointType::ReadOrWrite),
    (WatchKind::Write, BreakpointType::Write),
    (WatchKind::ReadWrite, BreakpointType::ReadOrWrite),
];

const WATCH_SIZES: &[(u64, BreakpointSize)] = &[
    (1, BreakpointSize::Byte),
    (2, BreakpointSize::Word),
    (4, BreakpointSize::DWord),
    (8, BreakpointSize::QWord),
];

// Test: Install every valid watchpoint kind/length and reject invalid sizes.
// Expected: VM resume carries matching watchpoints; bad sizes return NonFatal.
#[test]
fn watchpoint_kinds_lengths_and_removal_reach_the_vm_boundary() {
    let mut fixture = VmFixture::new(Architecture::X86_64, false);
    let mut target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
    for &(kind, ty) in WATCH_KINDS {
        for &(length, size) in WATCH_SIZES {
            assert!(target.add_hw_watchpoint(0x200, length, kind).success());
            target.resume().unwrap();
            let bp = HardwareBreakpoint {
                address: 0x200,
                ty,
                size,
            };
            resume_events(&fixture.observed, [false, false], &[bp]).send(DebugStopReason::Break);
            assert!(target.remove_hw_watchpoint(0x200, length, kind).success());
            assert!(!target.remove_hw_watchpoint(0x200, length, kind).success());
        }
    }
    let bad_add = target.add_hw_watchpoint(0x200, 3, WatchKind::Write);
    let bad_rm = target.remove_hw_watchpoint(0x200, 3, WatchKind::Write);
    assert!(matches!(bad_add, Err(TargetError::NonFatal)));
    assert!(matches!(bad_rm, Err(TargetError::NonFatal)));
}

const EXPECTED_TARGET_XML: &str = concat!(
    "<?xml version=\"1.0\"?><!DOCTYPE target SYSTEM \"gdb-target.dtd\">",
    "<target><architecture>i386:x86-64</architecture>",
    "<xi:include href=\"i386-64bit.xml\"/></target>"
);

// Test: Read QEMU target description XML in small chunks and test bad annex.
// Expected: Chunks reconstruct valid XML, past-EOF returns 0, unknown fails.
#[test]
fn target_xml_supports_chunked_reads_and_unknown_annex_errors() {
    let mut fixture = VmFixture::new(Architecture::X86_64, false);
    let target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
    let root = read_annex_chunked(&target, b"target.xml");
    assert_eq!(root, EXPECTED_TARGET_XML);
    let core = read_annex_chunked(&target, b"i386-64bit.xml");
    assert!(core.contains("<feature name=\"org.gnu.gdb.i386.core\">"));
    assert!(core.contains("<reg name=\"rax\" bitsize=\"64\""));
    assert!(core.contains("<reg name=\"mxcsr\" bitsize=\"32\""));
    assert!(core.trim_end().ends_with("</feature>"));
    for (annex, len) in [
        (b"target.xml".as_slice(), root.len()),
        (b"i386-64bit.xml", core.len()),
    ] {
        let mut buf = [0; 10];
        let n = target
            .target_description_xml(annex, len as u64 + 10, 100, &mut buf)
            .success();
        assert_eq!(n, 0);
    }
    let bad = target.target_description_xml(b"missing.xml", 0, 10, &mut [0; 10]);
    assert!(matches!(bad, Err(TargetError::NonFatal)));
}
