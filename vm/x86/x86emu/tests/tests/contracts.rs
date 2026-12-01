// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::common::{SingleCellCpu, TestCpu, TestCpuError};
use futures::FutureExt;
use iced_x86::Register;
use test_with_tracing::test;
use x86defs::cpuid::Vendor;
use x86emu::{AlignmentMode, Emulator, Error, Gp, ReadKind, RegisterIndex, Segment};

// Test: Read and update aliases of a register containing distinct sign bits.
// Expected: Narrow reads truncate/sign-extend, byte/word writes preserve other
//       bits, and dword writes zero the high half.
#[test]
fn register_alias_sizing_and_updates() {
    for (register, unsigned, signed, updated) in [
        (Register::AL, 0x80, -128, 0xfedc_ba98_8765_80ef),
        (Register::AH, 0x80, -128, 0xfedc_ba98_8765_ef80),
        (Register::AX, 0x8080, -32640, 0xfedc_ba98_8765_cdef),
        (Register::EAX, 0x8765_8080, -2023391104, 0x89ab_cdef),
        (
            Register::RAX,
            0xfedc_ba98_8765_8080,
            -81985528930140032,
            0x0123_4567_89ab_cdef,
        ),
    ] {
        let index = RegisterIndex::from(register);
        assert_eq!(index.extended_index, Gp::RAX);
        assert_eq!(index.apply_sizing(0xfedc_ba98_8765_8080), unsigned);
        assert_eq!(index.apply_sizing_signed(0xfedc_ba98_8765_8080), signed);
        assert_eq!(
            index.apply_update(0xfedc_ba98_8765_8080, 0x0123_4567_89ab_cdef),
            updated
        );
    }
}

// Test: Convert decoder register aliases for every GP and segment register.
// Expected: Aliases target their architectural register, including high-byte
//       and REX byte registers, without truncating full-width Gp conversions.
#[test]
fn decoder_register_mapping() {
    for (gp, aliases) in [
        (
            Gp::RAX,
            [Register::AL, Register::AX, Register::EAX, Register::RAX],
        ),
        (
            Gp::RCX,
            [Register::CL, Register::CX, Register::ECX, Register::RCX],
        ),
        (
            Gp::RDX,
            [Register::DL, Register::DX, Register::EDX, Register::RDX],
        ),
        (
            Gp::RBX,
            [Register::BL, Register::BX, Register::EBX, Register::RBX],
        ),
        (
            Gp::RSP,
            [Register::SPL, Register::SP, Register::ESP, Register::RSP],
        ),
        (
            Gp::RBP,
            [Register::BPL, Register::BP, Register::EBP, Register::RBP],
        ),
        (
            Gp::RSI,
            [Register::SIL, Register::SI, Register::ESI, Register::RSI],
        ),
        (
            Gp::RDI,
            [Register::DIL, Register::DI, Register::EDI, Register::RDI],
        ),
        (
            Gp::R8,
            [Register::R8L, Register::R8W, Register::R8D, Register::R8],
        ),
        (
            Gp::R9,
            [Register::R9L, Register::R9W, Register::R9D, Register::R9],
        ),
        (
            Gp::R10,
            [
                Register::R10L,
                Register::R10W,
                Register::R10D,
                Register::R10,
            ],
        ),
        (
            Gp::R11,
            [
                Register::R11L,
                Register::R11W,
                Register::R11D,
                Register::R11,
            ],
        ),
        (
            Gp::R12,
            [
                Register::R12L,
                Register::R12W,
                Register::R12D,
                Register::R12,
            ],
        ),
        (
            Gp::R13,
            [
                Register::R13L,
                Register::R13W,
                Register::R13D,
                Register::R13,
            ],
        ),
        (
            Gp::R14,
            [
                Register::R14L,
                Register::R14W,
                Register::R14D,
                Register::R14,
            ],
        ),
        (
            Gp::R15,
            [
                Register::R15L,
                Register::R15W,
                Register::R15D,
                Register::R15,
            ],
        ),
    ] {
        for (alias, expected) in
            aliases
                .into_iter()
                .zip([0x88, 0x7788, 0x5566_7788, 0x1122_3344_5566_7788])
        {
            let index = RegisterIndex::from(alias);
            assert_eq!(index.extended_index, gp, "{alias:?}");
            assert_eq!(index.apply_sizing(0x1122_3344_5566_7788), expected);
        }
        assert_eq!(RegisterIndex::from(gp).apply_sizing(u64::MAX), u64::MAX);
    }
    for (alias, gp) in [
        (Register::AH, Gp::RAX),
        (Register::CH, Gp::RCX),
        (Register::DH, Gp::RDX),
        (Register::BH, Gp::RBX),
    ] {
        let index = RegisterIndex::from(alias);
        assert_eq!(index.extended_index, gp);
        assert_eq!(index.apply_update(0x1234_5678, 0xab), 0x1234_ab78);
    }
    for (alias, segment) in [
        (Register::ES, Segment::ES),
        (Register::CS, Segment::CS),
        (Register::SS, Segment::SS),
        (Register::DS, Segment::DS),
        (Register::FS, Segment::FS),
        (Register::GS, Segment::GS),
    ] {
        assert_eq!(Segment::from(alias) as usize, segment as usize);
    }
}

// Test: Submit truncated encodings, invalid LOCK MOV, a non-memory instruction,
//       and a decoded but unsupported memory instruction.
// Expected: Distinct public errors preserve state, memory and read history.
#[test]
fn decode_and_dispatch_errors() {
    for (bytes, expected) in [
        (&[][..], 0),
        (&[0x48, 0x8b][..], 0),
        (&[0xf0, 0x48, 0x8b, 0x00][..], 1),
        (&[0x90][..], 2),
        (&[0x48, 0x8d, 0x00][..], 3), // lea rax, [rax]
    ] {
        let mut cpu = SingleCellCpu::<u64>::new(0x202.into());
        cpu.state.rip = 0x4000;
        cpu.mem_val = 0x81ff;
        let before = cpu.state.clone();
        let error = Emulator::new(&mut cpu, Vendor::INTEL, bytes)
            .run()
            .now_or_never()
            .unwrap()
            .unwrap_err();
        match (expected, *error) {
            (0, Error::NotEnoughBytes) | (1, Error::DecodeFailure) => {}
            (2, Error::NonMemoryOrPortInstruction(actual))
            | (3, Error::UnsupportedInstruction(actual)) => assert_eq!(actual, bytes),
            (_, other) => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(cpu.state, before);
        assert_eq!(cpu.mem_val, 0x81ff);
        assert!(cpu.memory_reads.is_empty());
    }
}

// Test: Single-step an emulated load with a nonzero starting instruction pointer.
// Expected: The load and RIP commit before #DB; only the trap flag is cleared.
#[test]
fn debug_trap_commits_completed_instruction() {
    let mut cpu = SingleCellCpu::<u64>::new(0x702.into());
    cpu.state.rip = 0x4000;
    cpu.state.gps[Gp::RBX as usize] = 0x200;
    cpu.valid_gva = 0x200;
    cpu.mem_val = 0x0123_4567_89ab_cdef;
    let mut expected = cpu.state.clone();
    expected.gps[Gp::RAX as usize] = 0x0123_4567_89ab_cdef;
    expected.rip = 0x4003;
    expected.rflags.set_trap(false);
    let error = Emulator::new(&mut cpu, Vendor::INTEL, &[0x48, 0x8b, 0x03])
        .run()
        .now_or_never()
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        *error,
        Error::InstructionException(x86defs::Exception::DEBUG, None, _)
    ));
    assert_eq!(cpu.state, expected);
    assert_eq!(cpu.mem_val, 0x0123_4567_89ab_cdef);
    assert_eq!(cpu.memory_reads, [(0x200, 8, ReadKind::ReadOnly)]);
}

// Test: Read/write FS-relative memory and propagate a backend address fault.
// Expected: The public helpers use the segment base exactly once, preserve
//       byte order and CPU state, and report the failing linear address.
#[test]
fn public_memory_helpers() {
    let mut cpu = SingleCellCpu::<u64>::new(0x202.into());
    cpu.state.segs[Segment::FS as usize].base = 0x1000;
    cpu.valid_gva = 0x1020;
    cpu.mem_val = 0x8877_6655_4433_2211;
    let before = cpu.state.clone();
    let mut emu = Emulator::new(&mut cpu, Vendor::INTEL, &[]);
    let mut bytes = [0; 4];
    emu.read_memory(
        Segment::FS,
        0x20,
        AlignmentMode::Standard,
        &mut bytes,
        ReadKind::ReadOnly,
    )
    .now_or_never()
    .unwrap()
    .unwrap();
    assert_eq!(bytes, [0x11, 0x22, 0x33, 0x44]);
    emu.write_memory(Segment::FS, 0x20, AlignmentMode::Unaligned, &[0xfe, 0x81])
        .now_or_never()
        .unwrap()
        .unwrap();
    let error = emu
        .read_memory(
            Segment::FS,
            0x28,
            AlignmentMode::Standard,
            &mut bytes,
            ReadKind::ReadOnly,
        )
        .now_or_never()
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        error,
        Error::MemoryAccess(0x1028, _, TestCpuError::BadAddress)
    ));
    assert_eq!(cpu.state, before);
    assert_eq!(cpu.mem_val, 0x8877_6655_4433_81fe);
    assert_eq!(
        cpu.memory_reads,
        [
            (0x1020, 4, ReadKind::ReadOnly),
            (0x1028, 4, ReadKind::ReadOnly)
        ]
    );
}

fn code_segment_cpu(default: bool, efer: u64) -> SingleCellCpu<u64> {
    let mut cpu = SingleCellCpu::<u64>::new(2.into());
    cpu.state.cr0 = x86defs::X64_CR0_PE;
    cpu.state.efer = efer;
    if efer != 0 {
        cpu.state.cr0 |= x86defs::X64_CR0_PG;
        cpu.state.cr4 = x86defs::X64_CR4_PAE;
    }
    cpu.state.gps = [0; 16];
    cpu.state.gps[Gp::RSP as usize] = 0x1000;
    cpu.state.segs = [x86defs::SegmentRegister {
        base: 0,
        limit: u32::MAX,
        selector: 0x10,
        attributes: x86defs::X64_DEFAULT_DATA_SEGMENT_ATTRIBUTES,
    }; 6];
    cpu.state.segs[Segment::CS as usize] = x86defs::SegmentRegister {
        base: 0x2000,
        limit: 0x104,
        selector: 0x8,
        attributes: x86defs::SegmentAttributes::new()
            .with_segment_type(0xb)
            .with_non_system_segment(true)
            .with_present(true)
            .with_default(default),
    };
    cpu.state.rip = 0x100;
    cpu
}

// Test: Translate nonzero instruction pointers at and beyond CS.limit in
//       16/32-bit protected and compatibility modes.
// Expected: The last in-segment byte translates through CS.base; advancing
//       beyond it or starting beyond it returns None without state changes.
#[test]
fn linear_ip_respects_current_ip_at_segment_limit() {
    for default in [false, true] {
        for efer in [0, x86defs::X64_EFER_LMA | x86defs::X64_EFER_LME] {
            let mut cpu = code_segment_cpu(default, efer);
            let before = cpu.state.clone();
            let mut emu = Emulator::new(&mut cpu, Vendor::INTEL, &[]);
            assert_eq!(emu.linear_ip(4), Some(0x2104));
            assert_eq!(emu.linear_ip(5), None);
            assert_eq!(cpu.state, before);

            cpu.state.rip = 0x105;
            let before = cpu.state.clone();
            assert_eq!(
                Emulator::new(&mut cpu, Vendor::INTEL, &[]).linear_ip(0),
                None
            );
            assert_eq!(cpu.state, before);
        }
    }
}

// Test: Translate synthetic boundary IPs using the existing u64 arithmetic
//       in 16/32-bit modes, without adding narrower wrapping semantics.
// Expected: The computed target is limit-checked without overflow; u64 IP
//       and base additions still wrap, but 16/32-bit boundaries do not.
#[test]
fn linear_ip_preserves_non64_wrapping_contract() {
    for default in [false, true] {
        for (ip, displacement, base, limit, expected) in [
            (u64::MAX, 0, 0x2000, u32::MAX, None),
            (u64::MAX, 1, 0x2000, 0x104, Some(0x2000)),
            (0xffff, 1, 0x2000, 0xffff, None),
            (0xffff, 1, 0x2000, u32::MAX, Some(0x12000)),
            (0xffff_ffff, 1, 0x2000, u32::MAX, None),
            (0x100, 4, u64::MAX - 0x100, 0x104, Some(3)),
        ] {
            let mut cpu = code_segment_cpu(default, 0);
            cpu.state.rip = ip;
            cpu.state.segs[Segment::CS as usize].base = base;
            cpu.state.segs[Segment::CS as usize].limit = limit;
            let before = cpu.state.clone();
            assert_eq!(
                Emulator::new(&mut cpu, Vendor::INTEL, &[]).linear_ip(displacement),
                expected
            );
            assert_eq!(cpu.state, before);
        }
    }
}

// Test: Translate long-mode IPs beyond a nonzero CS base and small limit,
//       including a u64 addition that wraps.
// Expected: 64-bit mode ignores CS.base and CS.limit and retains u64 wrapping.
#[test]
fn linear_ip_preserves_64bit_segment_bypass() {
    let mut cpu = code_segment_cpu(false, x86defs::X64_EFER_LMA | x86defs::X64_EFER_LME);
    cpu.state.segs[Segment::CS as usize].attributes = cpu.state.segs[Segment::CS as usize]
        .attributes
        .with_long(true);
    let before = cpu.state.clone();
    let mut emu = Emulator::new(&mut cpu, Vendor::INTEL, &[]);
    assert_eq!(emu.linear_ip(4), Some(0x104));
    assert_eq!(emu.linear_ip(5), Some(0x105));
    assert_eq!(cpu.state, before);

    cpu.state.rip = u64::MAX;
    let before = cpu.state.clone();
    let mut emu = Emulator::new(&mut cpu, Vendor::INTEL, &[]);
    assert_eq!(emu.linear_ip(0), Some(u64::MAX));
    assert_eq!(emu.linear_ip(1), Some(0));
    assert_eq!(cpu.state, before);
}
