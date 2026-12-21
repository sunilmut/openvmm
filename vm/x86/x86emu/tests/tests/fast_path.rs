// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for `x86emu::fast_path::emulate_fast_path_set_bit` covering
//! BTS offsets, OR widths, transactional fallback, page boundaries, and
//! protected-mode segment limits.

use super::common::SingleCellCpu;
use super::common::TestCpu;
use iced_x86::code_asm::CodeAssembler;
use iced_x86::code_asm::bl;
use iced_x86::code_asm::bx;
use iced_x86::code_asm::byte_ptr;
use iced_x86::code_asm::dword_ptr;
use iced_x86::code_asm::ebx;
use iced_x86::code_asm::qword_ptr;
use iced_x86::code_asm::rax;
use iced_x86::code_asm::rbx;
use iced_x86::code_asm::word_ptr;
use test_with_tracing::test;
use x86defs::RFlags;
use x86defs::SegmentAttributes;
use x86defs::SegmentRegister;
use x86defs::X64_DEFAULT_DATA_SEGMENT_ATTRIBUTES;
use x86emu::Gp;
use x86emu::Segment;
use x86emu::fast_path::emulate_fast_path_set_bit;

const BTS_CASES: [(bool, i64, u32); 10] = [
    (true, -65, 32703),
    (true, -1, 32767),
    (true, 0, 0),
    (true, 63, 63),
    (true, 64, 64),
    (false, -33, 32735),
    (false, -1, 32767),
    (false, 0, 0),
    (false, 31, 31),
    (false, 32, 32),
];

fn check_bts_offset(wide: bool, offset: i64, expected: u32, locked: bool) {
    let mut cpu = SingleCellCpu::<u64>::new(RFlags::new().with_carry(true).with_direction(true));
    cpu.state.rip = 0x1200;
    cpu.state.gps[Gp::RAX as usize] = 0xffff_8000_0000_1000;
    cpu.state.gps[Gp::RBX as usize] = offset as u64;
    cpu.mem_val = 0xa581_00ff_7856_3412;
    let mut asm = CodeAssembler::new(64).unwrap();
    let a = if locked { asm.lock() } else { &mut asm };
    if wide {
        a.bts(qword_ptr(rax), rbx).unwrap();
    } else {
        a.bts(dword_ptr(rax), ebx).unwrap();
    }
    let bytes = asm.assemble(cpu.state.rip).unwrap();
    let mut expected_state = cpu.state.clone();
    expected_state.rip += bytes.len() as u64;
    expected_state.rflags.set_carry(false);
    assert_eq!(
        emulate_fast_path_set_bit(&bytes, &mut cpu),
        Some(expected),
        "wide={wide}, offset={offset}, locked={locked}"
    );
    assert_eq!(
        (cpu.state, cpu.mem_val),
        (expected_state, 0xa581_00ff_7856_3412)
    );
    assert!(cpu.memory_reads.is_empty());
}

fn check_or_width(width: u32, sign_bit: u32, bit: u32) {
    let flags = RFlags::new()
        .with_carry(true)
        .with_zero(true)
        .with_overflow(true)
        .with_direction(true);
    let mut cpu = SingleCellCpu::<u64>::new(flags);
    cpu.state.gps[Gp::RAX as usize] = 0x1230;
    cpu.state.gps[Gp::RBX as usize] = 1 << bit;
    let mut asm = CodeAssembler::new(64).unwrap();
    match width {
        1 => asm.or(byte_ptr(rax), bl).unwrap(),
        2 => asm.or(word_ptr(rax), bx).unwrap(),
        4 => asm.or(dword_ptr(rax), ebx).unwrap(),
        8 => asm.or(qword_ptr(rax), rbx).unwrap(),
        _ => unreachable!(),
    }
    let bytes = asm.assemble(0).unwrap();
    let mut expected_state = cpu.state.clone();
    expected_state.rip = bytes.len() as u64;
    expected_state.rflags = expected_state
        .rflags
        .with_carry(false)
        .with_overflow(false)
        .with_zero(false)
        .with_sign(bit == sign_bit)
        .with_parity(bit >= 8);
    assert_eq!(
        emulate_fast_path_set_bit(&bytes, &mut cpu),
        Some(0x230 * 8 + bit)
    );
    assert_eq!((cpu.state, cpu.mem_val), (expected_state, 0));
    assert!(cpu.memory_reads.is_empty());
}

fn protected_mode_cpu(base: u64, limit: u32) -> SingleCellCpu<u64> {
    let mut cpu = SingleCellCpu::<u64>::new(0.into());
    cpu.state.efer = 0;
    cpu.state.segs[Segment::CS as usize] = SegmentRegister {
        base: 0,
        limit: u32::MAX,
        selector: 0x8,
        attributes: SegmentAttributes::new()
            .with_segment_type(0xb)
            .with_non_system_segment(true)
            .with_present(true)
            .with_default(true)
            .with_granularity(true),
    };
    cpu.state.segs[Segment::DS as usize] = SegmentRegister {
        base,
        limit,
        selector: 0x10,
        attributes: X64_DEFAULT_DATA_SEGMENT_ATTRIBUTES,
    };
    cpu.state.gps[Gp::RAX as usize] = 0x100;
    cpu.state.gps[Gp::RBX as usize] = 1;
    cpu
}

// Test: Set bits using signed register offsets on both sides of a page.
// Expected: BTS reports the exact page bit, clears carry, advances RIP, and
// leaves all other state and backing memory untouched.
#[test]
fn bts_signed_offsets() {
    for (wide, offset, expected) in BTS_CASES {
        for locked in [false, true] {
            check_bts_offset(wide, offset, expected, locked);
        }
    }
}

// Test: OR a single set bit at the low and sign bit of each operand width.
// Expected: Reported bit includes the byte offset; logical flags match the
// nonzero result while unrelated flags and memory remain unchanged.
#[test]
fn or_operand_widths() {
    for (width, sign_bit) in [(1, 7), (2, 15), (4, 31), (8, 63)] {
        for bit in [0, sign_bit] {
            check_or_width(width, sign_bit, bit);
        }
    }
}

// Test: Offer incomplete, unsupported, register-only, and non-single-bit OR
// instructions, or request single stepping.
// Expected: Fallback returns None without committing CPU or memory changes.
#[test]
fn fallback_is_transactional() {
    for (bytes, mask, trap) in [
        (&[][..], 1, false),
        (&[0x0f][..], 1, false),
        (&[0x90][..], 1, false),
        (&[0x48, 0x09, 0xd8][..], 1, false), // or rax, rbx
        (&[0x48, 0x01, 0x18][..], 1, false), // add [rax], rbx
        (&[0x48, 0x09, 0x18][..], 0, false), // or [rax], rbx
        (&[0x48, 0x09, 0x18][..], 3, false),
        (&[0x48, 0x09, 0x18][..], 1, true),
    ] {
        let mut cpu = SingleCellCpu::<u64>::new(RFlags::new().with_carry(true).with_trap(trap));
        cpu.state.rip = 0x100;
        cpu.state.gps[Gp::RAX as usize] = 0x200;
        cpu.state.gps[Gp::RBX as usize] = mask;
        cpu.mem_val = 0x1234;
        let before = cpu.state.clone();
        assert_eq!(emulate_fast_path_set_bit(bytes, &mut cpu), None);
        assert_eq!((cpu.state, cpu.mem_val), (before, 0x1234));
        assert!(cpu.memory_reads.is_empty());
    }
}

// Test: Place a qword OR at the last page-contained address and one byte past,
// including an FS base that wraps the address.
// Expected: Only page-contained accesses succeed; rejection preserves state.
#[test]
fn page_boundary_and_segment_base() {
    for (address, base, expected) in [
        (0xff8, 0, Some(32704)),
        (0xff9, 0, None),
        (0x1008, u64::MAX - 0xf, Some(32704)),
        (0x1009, u64::MAX - 0xf, None),
    ] {
        let mut cpu = SingleCellCpu::<u64>::new(0.into());
        cpu.state.gps[Gp::RAX as usize] = address;
        cpu.state.gps[Gp::RBX as usize] = 1;
        cpu.state.segs[Segment::FS as usize].base = base;
        let before = cpu.state.clone();
        let bytes = [0x64, 0x48, 0x09, 0x18]; // or fs:[rax], rbx
        assert_eq!(emulate_fast_path_set_bit(&bytes, &mut cpu), expected);
        let mut expected_state = before;
        if expected.is_some() {
            expected_state.rip = 4;
        }
        assert_eq!(cpu.state, expected_state);
        assert!(cpu.memory_reads.is_empty());
    }
}

// Test: Use a protected-mode segment with aligned and unaligned boundaries.
// Expected: Fast path accepts whole-page segments only and falls back when an
// access could violate segment limits.
#[test]
fn protected_segment_fallback() {
    for (base, limit, expected) in [
        (0, 0xffff_ffff, Some(0x100 * 8)),
        (0x1000, 0xfff, Some(0x100 * 8)),
        (1, 0xffff_ffff, None),
        (0, 0xffe, None),
    ] {
        let mut cpu = protected_mode_cpu(base, limit);
        let mut expected_state = cpu.state.clone();
        if expected.is_some() {
            expected_state.rip = 2;
        }
        assert_eq!(emulate_fast_path_set_bit(&[0x09, 0x18], &mut cpu), expected);
        assert_eq!(cpu.state, expected_state);
        assert!(cpu.memory_reads.is_empty());
    }
}
