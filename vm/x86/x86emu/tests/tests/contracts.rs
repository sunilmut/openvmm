// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral unit tests for `x86emu` register aliases, decode/dispatch
//! errors, debug traps, public memory helpers, signed conditions, zero-count
//! REP MOVS, and `linear_ip` translation.

use super::common::SingleCellCpu;
use super::common::TestCpu;
use super::common::TestCpuError;
use super::common::run_test;
use super::common::run_wide_test;
use futures::FutureExt;
use iced_x86::IcedError;
use iced_x86::Register;
use iced_x86::code_asm::AsmMemoryOperand;
use iced_x86::code_asm::CodeAssembler;
use iced_x86::code_asm::byte_ptr;
use test_with_tracing::test;
use x86defs::Cr0;
use x86defs::Cr4;
use x86defs::Efer;
use x86defs::RFlags;
use x86defs::SegmentAttributes;
use x86defs::SegmentRegister;
use x86defs::X64_DEFAULT_DATA_SEGMENT_ATTRIBUTES;
use x86defs::cpuid::Vendor;
use x86emu::AlignmentMode;
use x86emu::Cpu;
use x86emu::Emulator;
use x86emu::Error;
use x86emu::Gp;
use x86emu::ReadKind;
use x86emu::RegisterIndex;
use x86emu::Segment;

const GP_ALIASES: [(Gp, [Register; 4]); 16] = [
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
];

fn long_mode_efer() -> u64 {
    Efer::new().with_lma(true).with_lme(true).into_bits()
}

fn code_segment_cpu(default: bool, efer: u64) -> SingleCellCpu<u64> {
    let mut cpu = SingleCellCpu::<u64>::new(2.into());
    let cr0 = Cr0::new().with_pe(true).with_pg(efer != 0);
    cpu.state.cr0 = cr0.into_bits();
    cpu.state.efer = efer;
    if efer != 0 {
        cpu.state.cr4 = Cr4::new().with_pae(true).into_bits();
    }
    cpu.state.gps = [0; 16];
    cpu.state.gps[Gp::RSP as usize] = 0x1000;
    cpu.state.segs = [SegmentRegister {
        base: 0,
        limit: u32::MAX,
        selector: 0x10,
        attributes: X64_DEFAULT_DATA_SEGMENT_ATTRIBUTES,
    }; 6];
    cpu.state.segs[Segment::CS as usize] = SegmentRegister {
        base: 0x2000,
        limit: 0x104,
        selector: 0x8,
        attributes: SegmentAttributes::new()
            .with_segment_type(0xb)
            .with_non_system_segment(true)
            .with_present(true)
            .with_default(default),
    };
    cpu.state.rip = 0x100;
    cpu
}

// Test: Read and update aliases of a register containing distinct sign bits.
// Expected: Narrow reads truncate/sign-extend, byte/word writes preserve
// upper bits, and dword writes zero-extend into 64 bits.
#[test]
fn register_alias_sizing_and_updates() {
    const BASE: u64 = 0xfedc_ba98_8765_8080;
    const NEW: u64 = 0x0123_4567_89ab_cdef;
    for (register, unsigned, signed, updated) in [
        (Register::AL, 0x80, -128, 0xfedc_ba98_8765_80ef),
        (Register::AH, 0x80, -128, 0xfedc_ba98_8765_ef80),
        (Register::AX, 0x8080, -32640, 0xfedc_ba98_8765_cdef),
        (Register::EAX, 0x8765_8080, -2_023_391_104, 0x89ab_cdef),
        (Register::RAX, BASE, -81_985_528_930_140_032, NEW),
    ] {
        let index = RegisterIndex::from(register);
        assert_eq!(index.extended_index, Gp::RAX);
        assert_eq!(index.apply_sizing(BASE), unsigned);
        assert_eq!(index.apply_sizing_signed(BASE), signed);
        assert_eq!(index.apply_update(BASE, NEW), updated);
    }
}

const HIGH_BYTE_ALIASES: [(Register, Gp); 4] = [
    (Register::AH, Gp::RAX),
    (Register::CH, Gp::RCX),
    (Register::DH, Gp::RDX),
    (Register::BH, Gp::RBX),
];

const SEGMENT_ALIASES: [(Register, Segment); 6] = [
    (Register::ES, Segment::ES),
    (Register::CS, Segment::CS),
    (Register::SS, Segment::SS),
    (Register::DS, Segment::DS),
    (Register::FS, Segment::FS),
    (Register::GS, Segment::GS),
];

fn fs_read(
    emu: &mut Emulator<'_, &mut SingleCellCpu<u64>>,
    off: u64,
    buf: &mut [u8],
) -> Result<(), Error<TestCpuError>> {
    emu.read_memory(
        Segment::FS,
        off,
        AlignmentMode::Standard,
        buf,
        ReadKind::ReadOnly,
    )
    .now_or_never()
    .unwrap()
}

// Test: Convert decoder register aliases for every GP and segment register.
// Expected: Aliases map to their architectural register, including high-byte
// and REX byte registers, without truncating full-width Gp conversions.
#[test]
fn decoder_register_mapping() {
    let expected = [0x88, 0x7788, 0x5566_7788, 0x1122_3344_5566_7788];
    for (gp, aliases) in GP_ALIASES {
        for (alias, want) in aliases.into_iter().zip(expected) {
            let index = RegisterIndex::from(alias);
            assert_eq!(index.extended_index, gp, "{alias:?}");
            assert_eq!(index.apply_sizing(0x1122_3344_5566_7788), want);
        }
        assert_eq!(RegisterIndex::from(gp).apply_sizing(u64::MAX), u64::MAX);
    }
    for (alias, gp) in HIGH_BYTE_ALIASES {
        let index = RegisterIndex::from(alias);
        assert_eq!(index.extended_index, gp);
        assert_eq!(index.apply_update(0x1234_5678, 0xab), 0x1234_ab78);
    }
    for (alias, segment) in SEGMENT_ALIASES {
        assert_eq!(Segment::from(alias) as usize, segment as usize);
    }
}

// Test: Submit truncated bytes, invalid LOCK MOV, a non-memory instruction,
// and an unsupported memory instruction.
// Expected: Distinct errors preserve CPU state, memory, and read history.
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
        assert_eq!((cpu.state, cpu.mem_val), (before, 0x81ff));
        assert!(cpu.memory_reads.is_empty());
    }
}

// Test: Single-step an emulated load with a nonzero starting IP.
// Expected: Load and RIP commit before #DB; only the trap flag clears.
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

// Test: Read and write FS-relative memory and propagate a backend fault.
// Expected: Helpers apply FS.base once, preserve CPU state and byte order,
// and report the failing linear address.
#[test]
fn public_memory_helpers() {
    let mut cpu = SingleCellCpu::<u64>::new(0x202.into());
    cpu.state.segs[Segment::FS as usize].base = 0x1000;
    cpu.valid_gva = 0x1020;
    cpu.mem_val = 0x8877_6655_4433_2211;
    let before = cpu.state.clone();
    let mut emu = Emulator::new(&mut cpu, Vendor::INTEL, &[]);
    let mut bytes = [0; 4];
    fs_read(&mut emu, 0x20, &mut bytes).unwrap();
    assert_eq!(bytes, [0x11, 0x22, 0x33, 0x44]);
    emu.write_memory(Segment::FS, 0x20, AlignmentMode::Unaligned, &[0xfe, 0x81])
        .now_or_never()
        .unwrap()
        .unwrap();
    let err = fs_read(&mut emu, 0x28, &mut bytes).unwrap_err();
    assert!(matches!(
        err,
        Error::MemoryAccess(0x1028, _, TestCpuError::BadAddress)
    ));
    assert_eq!((cpu.state, cpu.mem_val), (before, 0x8877_6655_4433_81fe));
    assert_eq!(
        cpu.memory_reads,
        [
            (0x1020, 4, ReadKind::ReadOnly),
            (0x1028, 4, ReadKind::ReadOnly)
        ]
    );
}

// IGNORED: linear_ip checks `offset` instead of `rip.wrapping_add(offset)`
// against CS.limit in 16/32-bit modes. Keep as a regression until fixed.
// Test: Translate nonzero IPs at and beyond CS.limit in 16/32-bit modes.
// Expected: In-segment byte translates via CS.base; past-limit returns None.
#[test]
#[ignore = "known product bug: linear_ip checks offset instead of rip+offset against CS.limit"]
fn linear_ip_respects_current_ip_at_segment_limit() {
    for default in [false, true] {
        for efer in [0, long_mode_efer()] {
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

// IGNORED: linear_ip checks `offset` instead of `rip.wrapping_add(offset)`
// against CS.limit in 16/32-bit modes. Keep as a regression until fixed.
// Test: Translate boundary IPs using u64 arithmetic in 16/32-bit modes.
// Expected: Computed targets are limit-checked without overflow while
// preserving u64 wrapping on IP and base additions.
#[test]
#[ignore = "known product bug: linear_ip checks offset instead of rip+offset against CS.limit"]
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
            let actual = Emulator::new(&mut cpu, Vendor::INTEL, &[]).linear_ip(displacement);
            assert_eq!((actual, cpu.state), (expected, before));
        }
    }
}

// Test: Translate long-mode IPs beyond a nonzero CS.base and small limit,
// including wrapping at u64::MAX.
// Expected: 64-bit mode ignores CS.base and CS.limit and wraps on u64.
#[test]
fn linear_ip_preserves_64bit_segment_bypass() {
    let mut cpu = code_segment_cpu(false, long_mode_efer());
    let cs = &mut cpu.state.segs[Segment::CS as usize];
    cs.attributes = cs.attributes.with_long(true);
    let before = cpu.state.clone();
    let mut emu = Emulator::new(&mut cpu, Vendor::INTEL, &[]);
    assert_eq!(
        (emu.linear_ip(4), emu.linear_ip(5)),
        (Some(0x104), Some(0x105))
    );
    assert_eq!(cpu.state, before);

    cpu.state.rip = u64::MAX;
    let before = cpu.state.clone();
    let mut emu = Emulator::new(&mut cpu, Vendor::INTEL, &[]);
    assert_eq!(
        (emu.linear_ip(0), emu.linear_ip(1)),
        (Some(u64::MAX), Some(0))
    );
    assert_eq!(cpu.state, before);
}

// Test: Evaluate signed SETcc conditions with comparison flags where SF != OF.
// Expected: Each condition writes its mathematical comparison result without
// modifying adjacent bytes or flags.
#[test]
fn signed_conditions_distinguish_sign_and_overflow() {
    type SetCc = fn(&mut CodeAssembler, AsmMemoryOperand) -> Result<(), IcedError>;
    for (left, right, flags) in [
        (i64::MIN, 1, 0x814),
        (i64::MAX, -1, 0x885),
        (-1, 1, 0x80),
        (1, -1, 0x11),
        (0, 0, 0x44),
    ] {
        let cases: [(bool, SetCc); 4] = [
            (left > right, CodeAssembler::setg),
            (left >= right, CodeAssembler::setge),
            (left < right, CodeAssembler::setl),
            (left <= right, CodeAssembler::setle),
        ];
        for (expected, instruction) in cases {
            let cpu = run_test(
                RFlags::new(),
                |asm| instruction(asm, byte_ptr(0x200)),
                |cpu| {
                    cpu.valid_gva = 0x200;
                    cpu.mem_val = 0x8172_6354_4536_27ff;
                    cpu.set_rflags(flags.into());
                },
            );
            assert_eq!(cpu.mem_val, 0x8172_6354_4536_2700 | u64::from(expected));
        }
    }
}

// Test: Execute zero-count REP MOVSB with inaccessible source/destination
// addresses in both direction modes.
// Expected: Completes without touching memory, pointers, or flags.
#[test]
fn zero_count_rep_movs_does_not_access_either_operand() {
    const SOURCE: u64 = 0x0001_0000_0000_0000;
    const DESTINATION: u64 = 0x0002_0000_0000_0000;
    for direction in [false, true] {
        let mut cpu = run_wide_test(
            RFlags::new(),
            true,
            |asm| asm.rep().movsb(),
            |cpu| {
                cpu.valid_gva = 0x100;
                cpu.mem_val = vec![0x81, 0, 0xff, 0x27];
                cpu.set_gp(Gp::RSI.into(), SOURCE);
                cpu.set_gp(Gp::RDI.into(), DESTINATION);
                cpu.set_gp(Gp::RCX.into(), 0);
                let mut flags = cpu.rflags();
                flags.set_direction(direction);
                cpu.set_rflags(flags);
            },
        );
        assert_eq!(cpu.gp(Gp::RSI.into()), SOURCE);
        assert_eq!(cpu.gp(Gp::RDI.into()), DESTINATION);
        assert_eq!(cpu.gp(Gp::RCX.into()), 0);
        assert_eq!(cpu.mem_val, [0x81, 0, 0xff, 0x27]);
    }
}
