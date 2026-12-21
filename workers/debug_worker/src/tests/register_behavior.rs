// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Register wire-image serialization and architecture translation unit tests.

use super::*;
use crate::gdb::arch::x86::I8086;
use crate::gdb::arch::x86::X86_64_QEMU;
use crate::gdb::arch::x86::reg::X86_64CoreRegs;
use crate::gdb::arch::x86::reg::X86CoreRegs;
use crate::gdb::arch::x86::reg::X86SegmentRegs;
use crate::gdb::arch::x86::reg::X87FpuInternalRegs;
use crate::gdb::arch::x86::reg::id::X86_64CoreRegId;
use crate::gdb::arch::x86::reg::id::X86SegmentRegId;
use crate::gdb::targets::TargetArch;
use crate::gdb::targets::VmTarget;
use gdbstub::arch::RegId;
use gdbstub::arch::Registers;
use gdbstub::common::Tid;
use gdbstub::target::TargetError;
use gdbstub::target::ext::base::multithread::MultiThreadBase;
use gdbstub::target::ext::base::single_register_access::SingleRegisterAccess;
use gdbstub_arch::aarch64::AArch64;
use gdbstub_arch::aarch64::reg::AArch64CoreRegs;
use gdbstub_arch::aarch64::reg::id::AArch64RegId;

fn serialize(regs: &impl Registers) -> Vec<u8> {
    let mut bytes = Vec::new();
    regs.gdb_serialize(|byte| bytes.push(byte.expect("register byte unavailable")));
    bytes
}

// Test: Decode and re-encode the x64 GDB register image and check reg IDs.
// Expected: Endianness and ID widths match; truncated inputs and bad IDs fail.
#[test]
fn x64_register_wire_image_round_trips_and_rejects_truncation() {
    let bytes: Vec<_> = (0..608).map(|i| (i % 251) as u8).collect();
    let mut regs = X86_64CoreRegs::default();
    regs.gdb_deserialize(&bytes).unwrap();
    assert_eq!(serialize(&regs), bytes);
    let expected_gp =
        std::array::from_fn(|i| u64::from_le_bytes(bytes[i * 8..][..8].try_into().unwrap()));
    let expected_xmm = std::array::from_fn(|i| {
        u128::from_le_bytes(bytes[348 + i * 16..][..16].try_into().unwrap())
    });
    assert_eq!((regs.regs, regs.xmm), (expected_gp, expected_xmm));
    assert_eq!(
        regs.pc(),
        u64::from_le_bytes(bytes[128..136].try_into().unwrap())
    );
    let size: usize = (0..66)
        .map(|id| X86_64CoreRegId::from_raw_id(id).unwrap().1.unwrap().get())
        .sum();
    assert_eq!(size, bytes.len());
    for id in [66, 255, usize::MAX] {
        assert!(X86_64CoreRegId::from_raw_id(id).is_none());
    }
    for end in 0..bytes.len() {
        assert!(
            X86_64CoreRegs::default()
                .gdb_deserialize(&bytes[..end])
                .is_err()
        );
    }
}

fn sample_x86_regs() -> X86CoreRegs {
    X86CoreRegs {
        eax: 0x1234_5678,
        ebx: 0x8765_4321,
        eip: 0x1020_3040,
        segments: X86SegmentRegs {
            cs: 8,
            ..Default::default()
        },
        st: [[0x5a; 10]; 8],
        xmm: [0x1122; 8],
        mxcsr: 0x1f80,
        ..Default::default()
    }
}

// Test: Serialize early-boot x86 integer, segment, x87, and XMM registers.
// Expected: Little-endian fields match wire order and short inputs fail.
#[test]
fn x86_register_serialization_preserves_field_order_and_rejects_short_input() {
    let regs = sample_x86_regs();
    let bytes = serialize(&regs);
    assert_eq!(bytes.len(), 308);
    assert_eq!(&bytes[..4], &regs.eax.to_le_bytes());
    assert_eq!(&bytes[12..16], &regs.ebx.to_le_bytes());
    assert_eq!(&bytes[32..36], &regs.eip.to_le_bytes());
    assert_eq!(&bytes[40..44], &8u32.to_le_bytes());
    assert_eq!(
        (&bytes[64..144], &bytes[144..176]),
        (&[0x5a; 80][..], &[0; 32][..])
    );
    let xmm_ok = bytes[176..304]
        .chunks_exact(16)
        .all(|x| x == 0x1122u128.to_le_bytes());
    assert!(xmm_ok);
    assert_eq!(&bytes[304..], &0x1f80u32.to_le_bytes());
    for len in [0, 100, 307] {
        let mut out = X86CoreRegs::default();
        assert!(out.gdb_deserialize(&bytes[..len]).is_err());
    }
}

// Test: Round-trip x87 internal and segment register wire images.
// Expected: Selectors decode in CS/SS/DS/ES/FS/GS order; wrong sizes fail.
#[test]
fn x87_and_segment_wire_images_validate_their_exact_lengths() {
    let mut fpu = X87FpuInternalRegs::default();
    let fpu_bytes: Vec<_> = (0..32).collect();
    fpu.gdb_deserialize(&fpu_bytes).unwrap();
    assert_eq!(serialize(&fpu), fpu_bytes);
    let mut segments = X86SegmentRegs::default();
    let seg_bytes: Vec<_> = (0..24).rev().collect();
    segments.gdb_deserialize(&seg_bytes).unwrap();
    assert_eq!(serialize(&segments), seg_bytes);
    assert_eq!(
        segments,
        X86SegmentRegs {
            cs: 0x1415_1617,
            ss: 0x1011_1213,
            ds: 0x0c0d_0e0f,
            es: 0x0809_0a0b,
            fs: 0x0405_0607,
            gs: 0x0001_0203,
        }
    );
    for size in 0..40 {
        assert_eq!(fpu.gdb_deserialize(&vec![0; size]).is_ok(), size == 32);
        assert_eq!(segments.gdb_deserialize(&vec![0; size]).is_ok(), size == 24);
    }
}

// Test: Read x64 and early-boot register files through the GDB target.
// Expected: VM RPC values map to GDB order and i8086 truncates to 32 bits.
#[test]
fn bulk_register_reads_translate_vm_rpc_snapshots() {
    let mut fixture = VmFixture::new(Architecture::X86_64, false);
    let mut target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
    let mut regs = X86_64CoreRegs::default();
    target
        .read_registers(&mut regs, Tid::new(2).unwrap())
        .success();
    assert!(matches!(event(&fixture.observed), Observed::Get(1)));
    let order = [0, 3, 1, 2, 6, 7, 5, 4, 8, 9, 10, 11, 12, 13, 14, 15];
    assert_eq!(regs.regs, order.map(|i| (1u64 << 32) + 0x100 + i));
    assert_eq!((regs.rip, regs.eflags), (0x1234_5678_9abc_def0, 0x202));
    assert_eq!((regs.segments.cs, regs.segments.gs), (8, 48));
    assert_eq!((regs.fs_base, regs.k_gs_base), (0x1111, 0x3333));
    let cr = (regs.cr0, regs.cr2, regs.cr3, regs.cr4, regs.cr8, regs.efer);
    assert_eq!(cr, (0x10, 0x20, 0x30, 0x40, 0x80, 0xd01));
    let mut target = VmTarget::<I8086>::new(fixture.proxy.as_mut().unwrap());
    let mut x86 = X86CoreRegs::default();
    target
        .read_registers(&mut x86, Tid::new(2).unwrap())
        .success();
    let gpr = [
        x86.eax, x86.ecx, x86.edx, x86.ebx, x86.esp, x86.ebp, x86.esi, x86.edi,
    ];
    assert_eq!(
        gpr,
        [0x100, 0x101, 0x102, 0x103, 0x104, 0x105, 0x106, 0x107]
    );
    assert_eq!(x86.eip, 0x9abc_def0);
}

// Test: Write a complete x64 GDB integer register file to the target.
// Expected: SetVpState reorders GPRs for the VM and retains other state.
#[test]
fn bulk_register_writes_emit_vm_order_state_updates() {
    let mut fixture = VmFixture::new(Architecture::X86_64, false);
    let mut target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
    let regs = X86_64CoreRegs {
        regs: std::array::from_fn(|i| 0x500 + i as u64),
        rip: 0x6789,
        eflags: 0x246,
        ..Default::default()
    };
    target
        .write_registers(&regs, Tid::new(2).unwrap())
        .success();
    assert!(matches!(event(&fixture.observed), Observed::Get(1)));
    let Observed::Set(vp, state) = event(&fixture.observed) else {
        panic!("expected state update");
    };
    let DebuggerVpState::X86_64(state) = *state else {
        panic!("wrong VM architecture");
    };
    assert_eq!(vp, 1);
    let order = [0, 2, 3, 1, 7, 6, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15];
    let DebuggerVpState::X86_64(mut expected) = *snapshot(Architecture::X86_64, 1) else {
        unreachable!();
    };
    expected.gp = order.map(|i| 0x500 + i);
    expected.rip = 0x6789;
    expected.rflags = 0x246;
    assert_eq!(state, expected);
}

fn assert_x64_single_write(
    fixture: &mut VmFixture,
    id: X86_64CoreRegId,
    mutate: impl FnOnce(&mut X86VpState),
) {
    let mut target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
    target
        .write_register(Tid::new(1).unwrap(), id, &[0x34, 0x12])
        .success();
    assert!(matches!(event(&fixture.observed), Observed::Get(0)));
    let Observed::Set(0, state) = event(&fixture.observed) else {
        panic!("expected VP 0 update");
    };
    let DebuggerVpState::X86_64(state) = *state else {
        panic!("wrong VM architecture");
    };
    let DebuggerVpState::X86_64(mut expected) = *snapshot(Architecture::X86_64, 0) else {
        unreachable!();
    };
    mutate(&mut expected);
    assert_eq!(state, expected);
}

// Test: Read x64 single registers and write RAX, RIP, and EFLAGS.
// Expected: Widths hold, unsupported reads are NonFatal, writes emit updates.
#[test]
fn x64_single_register_access_preserves_widths_and_emits_updates() {
    let mut fixture = VmFixture::new(Architecture::X86_64, false);
    for (id, expected) in [
        (
            X86_64CoreRegId::Segment(X86SegmentRegId::CS),
            8u32.to_le_bytes().to_vec(),
        ),
        (X86_64CoreRegId::Efer, 0xd01u64.to_le_bytes().to_vec()),
    ] {
        let mut target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
        let mut bytes = [0xcc; 16];
        let len = target
            .read_register(Tid::new(1).unwrap(), id, &mut bytes)
            .success();
        assert_eq!(&bytes[..len], expected);
        assert!(bytes[len..].iter().all(|b| *b == 0xcc));
        assert!(matches!(event(&fixture.observed), Observed::Get(0)));
    }
    {
        let mut target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
        let res = target.read_register(Tid::new(1).unwrap(), X86_64CoreRegId::Rip, &mut [0; 8]);
        assert!(matches!(res, Err(TargetError::NonFatal)));
        assert!(matches!(event(&fixture.observed), Observed::Get(0)));
    }
    assert_x64_single_write(&mut fixture, X86_64CoreRegId::Gpr(0), |s| s.gp[0] = 0x1234);
    assert_x64_single_write(&mut fixture, X86_64CoreRegId::Rip, |s| s.rip = 0x1234);
    assert_x64_single_write(&mut fixture, X86_64CoreRegId::Eflags, |s| s.rflags = 0x1234);
}

// Test: Read ARM64 bulk and single integer/SP/PC/PSTATE registers via GDB.
// Expected: VP selection and architectural widths match the RPC snapshot.
#[test]
fn arm64_register_reads_expose_rpc_values() {
    let mut fixture = VmFixture::new(Architecture::Aarch64, false);
    let mut target = VmTarget::<AArch64>::new(fixture.proxy.as_mut().unwrap());
    let mut regs = AArch64CoreRegs::default();
    target
        .read_registers(&mut regs, Tid::new(2).unwrap())
        .success();
    let expected_x = std::array::from_fn(|i| (1u64 << 32) + 0x200 + i as u64);
    assert_eq!(regs.x, expected_x);
    assert_eq!((regs.sp, regs.pc, regs.cpsr), (0x2000, 0x3000, 5));
    assert!(matches!(event(&fixture.observed), Observed::Get(1)));
    let tid = Tid::new(1).unwrap();
    for (id, value, width) in [
        (AArch64RegId::X(30), 0x21e, 8),
        (AArch64RegId::Sp, 0x2000, 8),
        (AArch64RegId::Pc, 0x3000, 8),
        (AArch64RegId::Pstate, 5, 4),
    ] {
        let mut bytes = [0; 8];
        assert_eq!(target.read_register(tid, id, &mut bytes).success(), width);
        assert_eq!(u64::from_le_bytes(bytes), value);
        assert!(matches!(event(&fixture.observed), Observed::Get(0)));
    }
}

// Test: Request unsupported ARM64 system/SIMD reads and register writes.
// Expected: Unsupported operations return TargetError::NonFatal cleanly.
#[test]
fn arm64_unsupported_register_operations_are_rejected() {
    let mut fixture = VmFixture::new(Architecture::Aarch64, false);
    let mut target = VmTarget::<AArch64>::new(fixture.proxy.as_mut().unwrap());
    let tid = Tid::new(1).unwrap();
    for id in [AArch64RegId::System(0xffff), AArch64RegId::V(0)] {
        let res = target.read_register(tid, id, &mut [0; 16]);
        assert!(matches!(res, Err(TargetError::NonFatal)));
        assert!(matches!(event(&fixture.observed), Observed::Get(0)));
    }
    let regs = AArch64CoreRegs::default();
    assert!(matches!(
        target.write_registers(&regs, tid),
        Err(TargetError::NonFatal)
    ));
    let res = target.write_register(tid, AArch64RegId::Pc, &[0; 8]);
    assert!(matches!(res, Err(TargetError::NonFatal)));
    assert!(matches!(event(&fixture.observed), Observed::Get(0)));
    assert!(matches!(event(&fixture.observed), Observed::Get(0)));
}

// Test: Translate an EL0 ARM64 RPC snapshot via bulk and single-register APIs.
// Expected: Both paths expose SP_EL0 instead of SP_EL1.
#[test]
fn arm64_el0_reads_use_the_user_stack() {
    let mut state = snapshot(Architecture::Aarch64, 0);
    let DebuggerVpState::Aarch64(arm) = state.as_mut() else {
        unreachable!();
    };
    arm.cpsr = 0;
    let mut regs = AArch64CoreRegs::default();
    assert!(AArch64::registers(&state, &mut regs).is_ok());
    assert_eq!(regs.sp, 0x1000);
    let mut bytes = [0; 8];
    assert_eq!(
        AArch64::register(&state, AArch64RegId::Sp, &mut bytes).ok(),
        Some(8)
    );
    assert_eq!(u64::from_le_bytes(bytes), 0x1000);
}

fn assert_mismatched_arch_rejected(architecture: Architecture) {
    let mut fixture = VmFixture::new(architecture, false);
    let tid = Tid::new(1).unwrap();
    let count = if matches!(architecture, Architecture::Aarch64) {
        let mut t = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
        assert!(matches!(
            t.read_registers(&mut X86_64CoreRegs::default(), tid),
            Err(TargetError::NonFatal)
        ));
        assert!(matches!(
            t.read_register(tid, X86_64CoreRegId::Efer, &mut [0; 8]),
            Err(TargetError::NonFatal)
        ));
        assert!(matches!(
            t.write_registers(&X86_64CoreRegs::default(), tid),
            Err(TargetError::NonFatal)
        ));
        assert!(matches!(
            t.write_register(tid, X86_64CoreRegId::Rip, &[0; 8]),
            Err(TargetError::NonFatal)
        ));
        4
    } else {
        let mut t = VmTarget::<AArch64>::new(fixture.proxy.as_mut().unwrap());
        assert!(matches!(
            t.read_registers(&mut AArch64CoreRegs::default(), tid),
            Err(TargetError::NonFatal)
        ));
        assert!(matches!(
            t.read_register(tid, AArch64RegId::Pc, &mut [0; 8]),
            Err(TargetError::NonFatal)
        ));
        2
    };
    for _ in 0..count {
        assert!(matches!(event(&fixture.observed), Observed::Get(0)));
    }
    let mut t = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
    let mut bytes = [0xcc; 1];
    t.read_addrs(0x1234, &mut bytes, Tid::new(2).unwrap())
        .success();
    assert_eq!(bytes, [0]);
    assert!(matches!(
        event(&fixture.observed),
        Observed::Read(GuestAddress::Gva { vp: 1, gva: 0x1234 }, 1)
    ));
}

// Test: Run mismatched-arch register ops and unsupported i8086 register writes.
// Expected: All return NonFatal with no SetVpState RPC; subsequent reads work.
#[test]
fn wrong_architecture_and_early_boot_writes_are_rejected() {
    assert_mismatched_arch_rejected(Architecture::Aarch64);
    assert_mismatched_arch_rejected(Architecture::X86_64);
    let mut fixture = VmFixture::new(Architecture::X86_64, false);
    let mut target = VmTarget::<I8086>::new(fixture.proxy.as_mut().unwrap());
    let tid = Tid::new(1).unwrap();
    let r = target.read_register(tid, (), &mut [0; 4]);
    let w = target.write_register(tid, (), &[0; 4]);
    let bulk = target.write_registers(&X86CoreRegs::default(), tid);
    assert!(matches!(r, Err(TargetError::NonFatal)));
    assert!(matches!(w, Err(TargetError::NonFatal)));
    assert!(matches!(bulk, Err(TargetError::NonFatal)));
    for _ in 0..3 {
        assert!(matches!(event(&fixture.observed), Observed::Get(0)));
    }
    let mut bytes = [0xcc; 1];
    target
        .read_addrs(0x5678, &mut bytes, Tid::new(2).unwrap())
        .success();
    assert_eq!(bytes, [0]);
    let ev = event(&fixture.observed);
    assert!(matches!(
        ev,
        Observed::Read(GuestAddress::Gva { vp: 1, gva: 0x5678 }, 1)
    ));
}

// IGNORED: The register reader copies FS.base into both FS and GS outputs.
//
// Test: Read a VM snapshot containing distinct FS and GS bases.
// Expected: GDB receives the GS base supplied by the VM backend.
#[test]
#[ignore = "product bug: GS base is read from FS base"]
fn x64_gs_base_is_not_replaced_by_fs_base() {
    let mut registers = X86_64CoreRegs::default();
    assert!(X86_64_QEMU::registers(&snapshot(Architecture::X86_64, 0), &mut registers).is_ok());
    assert_eq!(registers.gs_base, 0x2222);
}

// IGNORED: x86 decoder requires 312 bytes while serializer emits 308.
//
// Test: Deserialize the exact x86 register image emitted by the serializer.
// Expected: A complete, untruncated register image round-trips successfully.
#[test]
#[ignore = "product bug: decoder rejects the serializer's complete 308-byte image"]
fn x86_register_wire_image_round_trips_at_its_serialized_length() {
    let registers = X86CoreRegs {
        eax: 0x1234,
        ..Default::default()
    };
    let mut decoded = X86CoreRegs::default();
    decoded.gdb_deserialize(&serialize(&registers)).unwrap();
    assert_eq!(decoded, registers);
}

// IGNORED: Single GPR writes use GDB indices directly in VM-order storage.
//
// Test: Write GDB's RBX register through the target and observe the VM update.
// Expected: RBX changes without modifying RCX.
#[test]
#[ignore = "product bug: single GPR writes do not translate GDB register order"]
fn single_rbx_write_updates_rbx_not_rcx() {
    let mut fixture = VmFixture::new(Architecture::X86_64, false);
    let mut target = VmTarget::<X86_64_QEMU>::new(fixture.proxy.as_mut().unwrap());
    target
        .write_register(
            Tid::new(1).unwrap(),
            X86_64CoreRegId::Gpr(1),
            &0xabcd_u64.to_le_bytes(),
        )
        .success();
    assert!(matches!(event(&fixture.observed), Observed::Get(0)));
    let Observed::Set(0, state) = event(&fixture.observed) else {
        panic!("expected VP zero update")
    };
    let DebuggerVpState::X86_64(state) = *state else {
        unreachable!()
    };
    assert_eq!(state.gp[3], 0xabcd);
    assert_eq!(state.gp[1], 0x101);
}
