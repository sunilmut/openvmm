// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral integration tests for `aarch64emu` covering syndrome decoding,
//! instruction fallback, error boundaries, atomic retries, and pair accesses.

use aarch64defs::Cpsr64;
use aarch64defs::EsrEl2;
use aarch64defs::ExceptionClass;
use aarch64defs::IssDataAbort;
use aarch64emu::AccessCpuState;
use aarch64emu::Cpu;
use aarch64emu::Emulator;
use aarch64emu::Error;
use aarch64emu::InterceptState;
use pal_async::async_test;

#[derive(Debug)]
enum TestCpuError {
    BadAddress,
}

struct TestCpu {
    valid_gva: u64,
    mem: u128,
    x: [u64; 31],
    q: [u128; 32],
    pc: u64,
    sp: u64,
    cpsr: u64,
    instruction: u32,
    fail_instruction: bool,
    compare_retries: usize,
    fail_compare: bool,
}

impl TestCpu {
    fn new() -> Self {
        let mut cpu = Self {
            valid_gva: 0x8000,
            mem: 0,
            x: [0; 31],
            q: [0; 32],
            pc: 0x1000,
            sp: 0,
            cpsr: 0,
            instruction: 0,
            fail_instruction: false,
            compare_retries: 0,
            fail_compare: false,
        };
        cpu.x[1] = 0x8000;
        cpu
    }
}

impl Cpu for TestCpu {
    type Error = TestCpuError;

    async fn read_instruction(&mut self, gva: u64, bytes: &mut [u8]) -> Result<(), Self::Error> {
        if !self.fail_instruction && gva == self.pc && bytes.len() == 4 {
            bytes.copy_from_slice(&self.instruction.to_le_bytes());
            Ok(())
        } else {
            Err(TestCpuError::BadAddress)
        }
    }

    async fn read_memory(&mut self, gva: u64, bytes: &mut [u8]) -> Result<(), Self::Error> {
        let end_mem = self.valid_gva.saturating_add(size_of::<u128>() as u64);
        if gva >= self.valid_gva && gva.saturating_add(bytes.len() as u64) <= end_mem {
            let begin = (gva - self.valid_gva) as usize;
            bytes.copy_from_slice(&self.mem.to_le_bytes()[begin..begin + bytes.len()]);
            Ok(())
        } else {
            Err(TestCpuError::BadAddress)
        }
    }

    async fn read_physical_memory(
        &mut self,
        gpa: u64,
        bytes: &mut [u8],
        exec: bool,
    ) -> Result<(), Self::Error> {
        assert!(!exec, "data-abort emulation must not fetch physical code");
        self.read_memory(gpa, bytes).await
    }

    async fn write_memory(&mut self, gva: u64, bytes: &[u8]) -> Result<(), Self::Error> {
        let end_mem = self.valid_gva.saturating_add(size_of::<u128>() as u64);
        if gva >= self.valid_gva && gva.saturating_add(bytes.len() as u64) <= end_mem {
            let begin = (gva - self.valid_gva) as usize;
            let mut val = self.mem.to_le_bytes();
            val[begin..begin + bytes.len()].copy_from_slice(bytes);
            self.mem = u128::from_le_bytes(val);
            Ok(())
        } else {
            Err(TestCpuError::BadAddress)
        }
    }

    async fn write_physical_memory(&mut self, gpa: u64, bytes: &[u8]) -> Result<(), Self::Error> {
        self.write_memory(gpa, bytes).await
    }

    async fn compare_and_write_memory(
        &mut self,
        gva: u64,
        current: &[u8],
        new: &[u8],
        success: &mut bool,
    ) -> Result<(), Self::Error> {
        if self.fail_compare {
            return Err(TestCpuError::BadAddress);
        }
        if self.compare_retries != 0 {
            self.compare_retries -= 1;
            *success = false;
            return Ok(());
        }
        if gva == self.valid_gva {
            let mut val = self.mem.to_le_bytes();
            if &val[..current.len()] == current {
                val[..new.len()].copy_from_slice(new);
                self.mem = u128::from_le_bytes(val);
                *success = true;
            } else {
                *success = false;
            }
            Ok(())
        } else {
            Err(TestCpuError::BadAddress)
        }
    }
}

impl AccessCpuState for TestCpu {
    fn commit(&mut self) {}
    fn x(&mut self, index: u8) -> u64 {
        self.x[index as usize]
    }
    fn update_x(&mut self, index: u8, data: u64) {
        self.x[index as usize] = data;
    }
    fn q(&self, index: u8) -> u128 {
        self.q[index as usize]
    }
    fn update_q(&mut self, index: u8, data: u128) {
        self.q[index as usize] = data;
    }
    fn d(&self, index: u8) -> u64 {
        self.q(index) as u64
    }
    fn update_d(&mut self, index: u8, data: u64) {
        self.update_q(index, data as u128);
    }
    fn h(&self, index: u8) -> u32 {
        self.d(index) as u32
    }
    fn update_h(&mut self, index: u8, data: u32) {
        self.update_q(index, data as u128);
    }
    fn s(&self, index: u8) -> u16 {
        self.h(index) as u16
    }
    fn update_s(&mut self, index: u8, data: u16) {
        self.update_q(index, data as u128);
    }
    fn b(&self, index: u8) -> u8 {
        self.s(index) as u8
    }
    fn update_b(&mut self, index: u8, data: u8) {
        self.update_q(index, data as u128);
    }
    fn sp(&mut self) -> u64 {
        self.sp
    }
    fn update_sp(&mut self, data: u64) {
        self.sp = data;
    }
    fn fp(&mut self) -> u64 {
        self.x[29]
    }
    fn update_fp(&mut self, data: u64) {
        self.x[29] = data;
    }
    fn lr(&mut self) -> u64 {
        self.x[30]
    }
    fn update_lr(&mut self, data: u64) {
        self.x[30] = data;
    }
    fn pc(&mut self) -> u64 {
        self.pc
    }
    fn update_pc(&mut self, data: u64) {
        self.pc = data;
    }
    fn cpsr(&mut self) -> Cpsr64 {
        self.cpsr.into()
    }
}

const fn ldadd(size: u8, acquire: bool, release: bool, rs: u8, rn: u8, rt: u8) -> u32 {
    let acquire = if acquire { 0x0080_0000 } else { 0 };
    let release = if release { 0x0040_0000 } else { 0 };
    0x3820_0000
        | (size as u32) << 30
        | acquire
        | release
        | (rs as u32) << 16
        | (rn as u32) << 5
        | (rt as u32)
}

fn syndrome(abort: IssDataAbort, il: bool) -> InterceptState {
    InterceptState {
        gpa: Some(0x8000),
        syndrome: EsrEl2::from(abort.with_isv(true)).with_il(il),
        ..Default::default()
    }
}

async fn check_syndrome_load(size: u8, signed: bool, wide: bool, il: bool) {
    let mut cpu = TestCpu::new();
    cpu.fail_instruction = true;
    cpu.mem = 0xffff_ffff_ffff_ff80;
    let abort = IssDataAbort::new()
        .with_srt(2)
        .with_sas(size)
        .with_sse(signed)
        .with_sf(wide);
    let intercept = syndrome(abort, il);
    Emulator::new(&mut cpu, &intercept).run().await.unwrap();
    let mut expected = match size {
        0 => 0x80,
        1 => 0xff80,
        2 => 0xffff_ff80,
        3 => 0xffff_ffff_ffff_ff80,
        _ => unreachable!(),
    };
    if signed {
        expected = 0xffff_ffff_ffff_ff80;
        if !wide {
            expected &= 0xffff_ffff;
        }
    }
    assert_eq!(cpu.x[2], expected);
    assert_eq!(cpu.pc, 0x1000 + if il { 4 } else { 2 });
}

async fn check_paired_store_fault(opcode: u32, zero_first: bool, zero_second: bool) {
    let mut cpu = TestCpu::new();
    cpu.valid_gva = 0x9000;
    let original = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
    cpu.mem = original;
    cpu.x[0] = 0x1111;
    cpu.x[2] = 0x2222;
    cpu.q[0] = 0x3333;
    cpu.q[2] = 0x4444;
    let opcode = if zero_first { opcode | 31 } else { opcode };
    let opcode = if zero_second {
        (opcode & !(31 << 10)) | (31 << 10)
    } else {
        opcode
    };
    cpu.instruction = opcode;
    let error = Emulator::new(&mut cpu, &InterceptState::default())
        .run()
        .await
        .unwrap_err();
    assert!(matches!(
        *error,
        Error::MemoryAccess(0x8000, _, TestCpuError::BadAddress)
    ));
    assert_eq!(cpu.mem, original);
    assert_eq!(cpu.pc, 0x1000);
}

async fn check_scalar_boundary(
    opcode: u32,
    write: bool,
    offset: u64,
    crosses_end: bool,
    expected_load: u64,
    expected_store: u128,
) {
    let original = 0x1020_3040_5060_7080_90a0_b0c0_d0e0_f001u128;
    let mut cpu = TestCpu::new();
    let address = 0x8000 + offset + u64::from(crosses_end);
    cpu.sp = address;
    cpu.x[0] = 0x1122_3344_5566_7788;
    cpu.x[2] = 0xa1a2_a3a4_a5a6_a7a8;
    cpu.q[0] = 0xb1b2_b3b4_b5b6_b7b8_c1c2_c3c4_c5c6_c7c8;
    cpu.cpsr = 0xa000_0000;
    cpu.instruction = opcode;
    cpu.mem = original;
    let result = Emulator::new(&mut cpu, &InterceptState::default())
        .run()
        .await;
    if crosses_end {
        assert!(matches!(
            *result.unwrap_err(),
            Error::MemoryAccess(a, _, TestCpuError::BadAddress) if a == address
        ));
        assert_eq!(
            (cpu.x[0], cpu.mem, cpu.pc),
            (0x1122_3344_5566_7788, original, 0x1000)
        );
    } else {
        result.unwrap();
        let expected_x0 = if write {
            0x1122_3344_5566_7788
        } else {
            expected_load
        };
        let expected_mem = if write { expected_store } else { original };
        assert_eq!(
            (cpu.x[0], cpu.mem, cpu.pc),
            (expected_x0, expected_mem, 0x1004)
        );
    }
    assert_eq!(
        (cpu.sp, cpu.x[1], cpu.x[2]),
        (address, 0x8000, 0xa1a2_a3a4_a5a6_a7a8)
    );
    assert_eq!(cpu.q[0], 0xb1b2_b3b4_b5b6_b7b8_c1c2_c3c4_c5c6_c7c8);
    assert_eq!(cpu.cpsr, 0xa000_0000);
}

// Test: Emulate physical data-abort reads for all access widths and extensions.
// Expected: Registers receive the extended value, PC advances by instruction
// length, and no instruction fetch is performed.
#[async_test]
async fn syndrome_loads_apply_width_sign_and_instruction_length() {
    for size in 0..4 {
        for signed in [false, true] {
            for wide in [false, true] {
                for il in [false, true] {
                    check_syndrome_load(size, signed, wide, il).await;
                }
            }
        }
    }
}

// Test: Emulate syndrome stores from a general register or the zero register.
// Expected: Only the selected byte range changes, register 31 writes zeros,
// and the PC advances once.
#[async_test]
async fn syndrome_stores_preserve_neighbors_and_zero_register_semantics() {
    for size in 0..4 {
        for register in [0, 31] {
            let mut cpu = TestCpu::new();
            cpu.x[0] = 0x1122_3344_5566_7788;
            cpu.mem = u128::MAX;
            let abort = IssDataAbort::new()
                .with_srt(register)
                .with_sas(size)
                .with_wnr(true);
            let intercept = syndrome(abort, true);
            Emulator::new(&mut cpu, &intercept).run().await.unwrap();
            let mask = (1u128 << (8 * (1 << size))) - 1;
            let value = if register == 31 {
                0
            } else {
                0x1122_3344_5566_7788
            };
            assert_eq!(cpu.mem, !mask | (value & mask));
            assert_eq!(cpu.pc, 0x1004);
        }
    }
}

// IGNORED: Existing entry42 regression, reproduced with the test enabled.
// Syndrome loads to XZR skip the memory access, hiding access failures and any
// device read side effects.
//
// Test: Load XZR through a valid syndrome when the memory access fails.
// Expected: Discarding the register result preserves the fault and PC.
#[async_test]
#[ignore = "syndrome loads to XZR incorrectly skip the memory access"]
async fn syndrome_zero_register_load_preserves_memory_faults() {
    let mut cpu = TestCpu::new();
    cpu.valid_gva = 0;
    cpu.fail_instruction = true;
    let mut intercept = syndrome(IssDataAbort::new().with_srt(31).with_sas(3), true);
    intercept.instruction_bytes = 0xf940_003fu32.to_le_bytes(); // LDR XZR, [X1]
    intercept.instruction_byte_count = 4;
    let error = Emulator::new(&mut cpu, &intercept).run().await.unwrap_err();
    assert!(matches!(
        *error,
        Error::MemoryAccess(0x8000, _, TestCpuError::BadAddress)
    ));
    assert_eq!(cpu.pc, 0x1000);
}

// Test: Fall back to instruction decoding when syndrome metadata is unusable.
// Expected: Missing/invalid syndrome fields and physical faults decode the
// provided instruction bytes and retire normally.
#[async_test]
async fn unusable_syndromes_fall_back_to_instruction_emulation() {
    for case in 0..5 {
        let mut cpu = TestCpu::new();
        cpu.mem = 0x8877_6655_4433_2211;
        let abort = IssDataAbort::new()
            .with_srt(2)
            .with_sas(3)
            .with_wnr(case == 4);
        let mut intercept = syndrome(abort, true);
        intercept.instruction_byte_count = 4;
        intercept.instruction_bytes = 0xf940_0022u32.to_le_bytes(); // LDR X2, [X1]
        match case {
            0 => intercept.gpa = None,
            1 => intercept.syndrome = intercept.syndrome.with_ec(ExceptionClass::SYSTEM.0),
            2 => intercept.syndrome = intercept.syndrome.with_d(false),
            3 | 4 => intercept.gpa = Some(0xdead_0000),
            _ => unreachable!(),
        }
        Emulator::new(&mut cpu, &intercept).run().await.unwrap();
        assert_eq!((cpu.x[2], cpu.pc), (0x8877_6655_4433_2211, 0x1004));
    }
}

// Test: Decode unsupported instruction encodings and truncated intercept bytes.
// Expected: Each returns its specific typed error without advancing the PC.
#[async_test]
async fn unsupported_instructions_do_not_retire() {
    for (opcode, byte_count) in [
        (0x0200_0000u32, 4),
        (0xd503_201f, 4),
        (0x0800_0000, 4),
        (0, 2),
    ] {
        let mut cpu = TestCpu::new();
        let intercept = InterceptState {
            instruction_bytes: opcode.to_le_bytes(),
            instruction_byte_count: byte_count,
            ..Default::default()
        };
        let error = Emulator::new(&mut cpu, &intercept).run().await.unwrap_err();
        match opcode {
            0x0200_0000 => {
                assert!(matches!(*error, Error::UnsupportedInstruction(v) if v == opcode))
            }
            0xd503_201f => {
                assert!(matches!(*error, Error::UnsupportedInstructionGroup(_, v) if v == opcode))
            }
            0x0800_0000 => assert!(
                matches!(*error, Error::UnsupportedLoadStoreInstruction(_, v) if v == opcode)
            ),
            _ => assert!(matches!(*error, Error::UnsupportedInstructionSet)),
        }
        assert_eq!(cpu.pc, 0x1000);
    }
}

// Test: Fail instruction fetch, data read, data write, and atomic CAS.
// Expected: Each returns MemoryAccess at the faulting address and keeps PC.
#[async_test]
async fn memory_failures_preserve_faulting_instruction_position() {
    for case in 0..4 {
        let mut cpu = TestCpu::new();
        cpu.fail_instruction = case == 0;
        cpu.fail_compare = case == 3;
        if case == 1 || case == 2 {
            cpu.valid_gva = 0x9000;
        }
        cpu.instruction = match case {
            0 | 1 => 0xf940_0022, // LDR X2, [X1]
            2 => 0xf900_0022,     // STR X2, [X1]
            3 => ldadd(3, false, false, 0, 1, 2),
            _ => unreachable!(),
        };
        let error = Emulator::new(&mut cpu, &InterceptState::default())
            .run()
            .await
            .unwrap_err();
        let expected_addr = if case == 0 { 0x1000 } else { 0x8000 };
        assert!(matches!(
            *error,
            Error::MemoryAccess(a, _, TestCpuError::BadAddress) if a == expected_addr
        ));
        assert_eq!(cpu.pc, 0x1000);
    }
}

const BORROWED_STORE_CASES: [(u32, usize, bool); 9] = [
    (0x3900_0020, 1, false),
    (0x7900_0020, 2, false),
    (0xb900_0020, 4, false),
    (0xf900_0020, 8, false),
    (0x3d00_0020, 1, true),
    (0x7d00_0020, 2, true),
    (0xbd00_0020, 4, true),
    (0xfd00_0020, 8, true),
    (0x3d80_0020, 16, true),
];

// Test: Store scalar and SIMD registers through nested borrowed CPU adapters.
// Expected: Each width writes exact low-order bytes and preserves neighbors.
#[async_test]
async fn borrowed_cpu_stores_preserve_scalar_and_simd_widths() {
    let value = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
    for (opcode, length, simd) in BORROWED_STORE_CASES {
        let mut cpu = TestCpu::new();
        cpu.x[0] = value as u64;
        cpu.q[0] = value;
        cpu.mem = u128::MAX;
        cpu.instruction = opcode;
        let mut borrowed = &mut cpu;
        Emulator::new(&mut borrowed, &InterceptState::default())
            .run()
            .await
            .unwrap();
        let mask = if length == 16 {
            u128::MAX
        } else {
            (1u128 << (8 * length)) - 1
        };
        let expected = if simd { value } else { value as u64 as u128 };
        assert_eq!((cpu.mem, cpu.pc), (!mask | (expected & mask), 0x1004));
    }
}

// Test: Retry an atomic update after compare/exchange contention.
// Expected: Returns the original value, updates memory once, and advances PC.
#[async_test]
async fn borrowed_cpu_atomic_retries_retire_once() {
    let mut cpu = TestCpu::new();
    cpu.compare_retries = 2;
    cpu.x[0] = 7;
    cpu.instruction = ldadd(3, false, false, 0, 1, 2);
    cpu.mem = 0x0123_4567_89ab_cdef_0000_0000_0000_000b;
    Emulator::new(&mut cpu, &InterceptState::default())
        .run()
        .await
        .unwrap();
    assert_eq!(cpu.x[2], 11);
    assert_eq!(cpu.mem, 0x0123_4567_89ab_cdef_0000_0000_0000_0012);
    assert_eq!((cpu.x[0], cpu.x[1], cpu.pc), (7, 0x8000, 0x1004));
}

// Test: Execute literal SIMD load and literal prefetch instructions.
// Expected: LDR Q0 loads the full 128-bit vector and PRFM retires without
// touching invalid guest memory.
#[async_test]
async fn literal_simd_and_prefetch_have_architectural_effects() {
    let mut cpu = TestCpu::new();
    cpu.mem = 0x1234_5678_9abc_def0_fedc_ba98_7654_3210;
    cpu.instruction = 0x9c00_0000 | (0x1c00 << 5); // LDR Q0, PC+0x7000
    Emulator::new(&mut cpu, &InterceptState::default())
        .run()
        .await
        .unwrap();
    assert_eq!(cpu.q[0], 0x1234_5678_9abc_def0_fedc_ba98_7654_3210);
    assert_eq!(cpu.mem, 0x1234_5678_9abc_def0_fedc_ba98_7654_3210);
    cpu.valid_gva = 0;
    cpu.instruction = 0xd800_0000; // PRFM literal
    Emulator::new(&mut cpu, &InterceptState::default())
        .run()
        .await
        .unwrap();
    assert_eq!(cpu.pc, 0x1008);
}

// Test: Fault the first write of scalar and SIMD paired-store instructions.
// Expected: MemoryAccess is returned without retiring or mutating memory.
#[async_test]
async fn paired_store_first_access_failures_preserve_guest_memory() {
    for opcode in [
        0x2900_0820u32,
        0xa900_0820,
        0x2d00_0820,
        0x6d00_0820,
        0xad00_0820,
    ] {
        for zero_first in [false, true] {
            for zero_second in [false, true] {
                check_paired_store_fault(opcode, zero_first, zero_second).await;
            }
        }
    }
}

// Test: Load SIMD scalars and post-index from SP.
// Expected: Scalar SIMD loads zero upper bits; stack load updates SP once.
#[async_test]
async fn borrowed_cpu_loads_update_vectors_and_stack_pointer() {
    for (opcode, expected, vector) in [
        (0xbd40_0020u32, 0x7654_3210u128, true),
        (0xfd40_0020, 0xfedc_ba98_7654_3210, true),
        (0xf840_87e0, 0xfedc_ba98_7654_3210, false),
    ] {
        let mut cpu = TestCpu::new();
        cpu.sp = 0x8000;
        cpu.q[0] = u128::MAX;
        cpu.instruction = opcode;
        cpu.mem = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
        Emulator::new(&mut cpu, &InterceptState::default())
            .run()
            .await
            .unwrap();
        if vector {
            assert_eq!((cpu.q[0], cpu.sp), (expected, 0x8000));
        } else {
            assert_eq!((cpu.x[0], cpu.sp), (expected as u64, 0x8008));
        }
        assert_eq!(cpu.pc, 0x1004);
    }
}

// Test: Decode unallocated load/store and SIMD instruction encodings.
// Expected: Each returns UnsupportedInstruction without mutating state.
#[async_test]
async fn unallocated_instruction_fields_are_rejected_without_side_effects() {
    for opcode in [
        0x0c01_0000u32,
        0x0ca0_0000,
        0x0d01_0000,
        0x8c00_0000,
        0x9920_0000,
        0xdc00_0000,
        0xbd80_0020,
        0xe900_0820,
        0xf880_0420,
    ] {
        let mut cpu = TestCpu::new();
        cpu.x[0] = 0x1234;
        cpu.instruction = opcode;
        cpu.mem = 0x5678;
        let error = Emulator::new(&mut cpu, &InterceptState::default())
            .run()
            .await
            .unwrap_err();
        assert!(matches!(*error, Error::UnsupportedInstruction(v) if v == opcode));
        assert_eq!((cpu.x[0], cpu.mem, cpu.pc), (0x1234, 0x5678, 0x1000));
    }
}

// IGNORED: Existing entry42 regression, also recorded by entry24 and
// reproduced with this test enabled. Supported paired stores write both
// operands at the first address, overwriting the first value.
//
// Test: Store two adjacent general-purpose registers with STP X0, X2, [X1].
// Expected: Both values appear at consecutive eight-byte addresses.
#[async_test]
#[ignore = "paired store writes its second operand to the first operand's address"]
async fn paired_store_writes_distinct_adjacent_addresses() {
    let mut cpu = TestCpu::new();
    cpu.x[0] = 0x1111_2222_3333_4444;
    cpu.x[2] = 0x5555_6666_7777_8888;
    cpu.instruction = 0xa900_0820;
    Emulator::new(&mut cpu, &InterceptState::default())
        .run()
        .await
        .unwrap();
    assert_eq!(cpu.mem, 0x5555_6666_7777_8888_1111_2222_3333_4444);
}

// Test: Decode LDR XZR, [X1] when the memory access fails.
// Expected: Discarding the result preserves the fault and PC.
#[async_test]
async fn decoded_zero_register_load_preserves_memory_faults() {
    let mut cpu = TestCpu::new();
    cpu.valid_gva = 0;
    cpu.instruction = 0xf940_003f;
    let error = Emulator::new(&mut cpu, &InterceptState::default())
        .run()
        .await
        .unwrap_err();
    assert!(matches!(
        *error,
        Error::MemoryAccess(0x8000, _, TestCpuError::BadAddress)
    ));
    assert_eq!(cpu.pc, 0x1000);
}

const SCALAR_BOUNDARY_CASES: [(u32, u32, u64, u64, u128); 4] = [
    (
        0x3940_03e0,
        0x3900_03e0,
        15,
        0x10,
        0x8820_3040_5060_7080_90a0_b0c0_d0e0_f001,
    ),
    (
        0x7940_03e0,
        0x7900_03e0,
        14,
        0x1020,
        0x7788_3040_5060_7080_90a0_b0c0_d0e0_f001,
    ),
    (
        0xb940_03e0,
        0xb900_03e0,
        12,
        0x1020_3040,
        0x5566_7788_5060_7080_90a0_b0c0_d0e0_f001,
    ),
    (
        0xf940_03e0,
        0xf900_03e0,
        8,
        0x1020_3040_5060_7080,
        0x1122_3344_5566_7788_90a0_b0c0_d0e0_f001,
    ),
];

// Test: Load and store at the last valid byte range and one byte past it.
// Expected: In-range accesses preserve peers; faults preserve state and SP.
#[async_test]
async fn scalar_access_boundaries_preserve_architectural_peers() {
    for (load, store, offset, expected_load, expected_store) in SCALAR_BOUNDARY_CASES {
        for (opcode, write) in [(load, false), (store, true)] {
            for crosses_end in [false, true] {
                check_scalar_boundary(
                    opcode,
                    write,
                    offset,
                    crosses_end,
                    expected_load,
                    expected_store,
                )
                .await;
            }
        }
    }
}

// Test: Fault pre/post-indexed 8-byte loads and stores straddling the end.
// Expected: MemoryAccess is returned while SP, destination, PC, and memory
// remain unchanged.
#[async_test]
async fn indexed_boundary_faults_do_not_commit_writeback() {
    let original = 0x1020_3040_5060_7080_90a0_b0c0_d0e0_f001u128;
    for opcode in [0xf840_8fe0, 0xf840_87e0, 0xf800_8fe0, 0xf800_87e0] {
        let mut cpu = TestCpu::new();
        cpu.sp = 0x800c; // Eight bytes do not fit, with or without +8.
        cpu.x[0] = 0x1122_3344_5566_7788;
        cpu.instruction = opcode;
        cpu.mem = original;
        let error = Emulator::new(&mut cpu, &InterceptState::default())
            .run()
            .await
            .unwrap_err();
        assert!(matches!(
            *error,
            Error::MemoryAccess(_, _, TestCpuError::BadAddress)
        ));
        assert_eq!(
            (cpu.sp, cpu.x[0], cpu.pc, cpu.mem),
            (0x800c, 0x1122_3344_5566_7788, 0x1000, original)
        );
    }
}

async fn check_pair_load(second_fault: bool) {
    let mem = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
    let mut cpu = TestCpu::new();
    cpu.sp = if second_fault { 0x8008 } else { 0x8000 };
    cpu.x[29] = 0x1111_2222_3333_4444;
    cpu.x[30] = 0x5555_6666_7777_8888;
    cpu.x[28] = 0x9999_aaaa_bbbb_cccc;
    cpu.cpsr = 0x6000_0000;
    cpu.instruction = 0xa8c1_7bfd; // LDP X29, X30, [SP], #16
    cpu.mem = mem;
    let result = Emulator::new(&mut cpu, &InterceptState::default())
        .run()
        .await;
    if second_fault {
        assert!(matches!(
            *result.unwrap_err(),
            Error::MemoryAccess(0x8010, _, TestCpuError::BadAddress)
        ));
        assert_eq!(
            (cpu.x[29], cpu.x[30], cpu.sp, cpu.pc),
            (0x1111_2222_3333_4444, 0x5555_6666_7777_8888, 0x8008, 0x1000)
        );
    } else {
        result.unwrap();
        assert_eq!(
            (cpu.x[29], cpu.x[30], cpu.sp, cpu.pc),
            (0xfedc_ba98_7654_3210, 0x0123_4567_89ab_cdef, 0x8010, 0x1004)
        );
    }
    assert_eq!(
        (cpu.x[28], cpu.cpsr, cpu.mem),
        (0x9999_aaaa_bbbb_cccc, 0x6000_0000, mem)
    );
}

// Test: Load frame/link register pairs when the second read succeeds or faults.
// Expected: Both payloads load on success; a second-read fault preserves both
// destinations, SP, flags, memory, and peer registers.
#[async_test]
async fn pair_load_second_access_fault_preserves_both_destinations() {
    for second_fault in [false, true] {
        check_pair_load(second_fault).await;
    }
}
