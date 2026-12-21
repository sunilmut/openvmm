// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for Hyper-V save/restore chunk wire layouts.

use crate::save_restore::*;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

const SAMPLE_GP_REGS: [u64; 18] = [
    0x8000_0000_0000_0001,
    0x8000_0000_0000_0002,
    0x8000_0000_0000_0003,
    0x8000_0000_0000_0004,
    0x8000_0000_0000_0005,
    0x8000_0000_0000_0006,
    0x8000_0000_0000_0007,
    0x8000_0000_0000_0008,
    0x8000_0000_0000_0009,
    0x8000_0000_0000_000a,
    0x8000_0000_0000_000b,
    0x8000_0000_0000_000c,
    0x8000_0000_0000_000d,
    0x8000_0000_0000_000e,
    0x8000_0000_0000_000f,
    0x8000_0000_0000_0010,
    0xffff_f800_1234_5678,
    0x202,
];

fn sample_gp_chunk(regs: &[u64; 18]) -> VpX64SaveChunkGpRegisters {
    VpX64SaveChunkGpRegisters {
        header: VmSaveChunkHeader {
            id: VmSaveChunkId::VP_GP_REGISTERS,
            data_length: 144,
            _padding: [0; 8],
        },
        rax: regs[0],
        rcx: regs[1],
        rdx: regs[2],
        rbx: regs[3],
        rsp: regs[4],
        rbp: regs[5],
        rsi: regs[6],
        rdi: regs[7],
        r8: regs[8],
        r9: regs[9],
        r10: regs[10],
        r11: regs[11],
        r12: regs[12],
        r13: regs[13],
        r14: regs[14],
        r15: regs[15],
        rip: regs[16],
        rflags: regs[17],
    }
}

fn expected_gp_wire(regs: &[u64; 18]) -> [u8; 176] {
    let mut wire = [0; 176];
    wire[..16].copy_from_slice(&[0, 0x50, 0, 0x30, 0x90, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    for (slot, value) in wire[16..160].chunks_exact_mut(8).zip(*regs) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
    wire[163] = 0xf0;
    wire
}

// Test: Encode and decode a saved x64 GP-register chunk followed by epilog.
// Expected: All 18 register values occupy their exact wire slots, payload
// length excludes the header, and the trailing epilog remains intact.
#[test]
fn x64_saved_register_chunk_preserves_wire_order_and_stream_boundary() {
    let chunk = sample_gp_chunk(&SAMPLE_GP_REGS);
    let wire = expected_gp_wire(&SAMPLE_GP_REGS);
    assert_eq!(chunk.as_bytes(), &wire[..160]);

    let (decoded, remaining) = VpX64SaveChunkGpRegisters::read_from_prefix(&wire).unwrap();
    assert_eq!(decoded.header.data_length, 144);
    assert_eq!(
        (decoded.rdx, decoded.rbx, decoded.rsp),
        (SAMPLE_GP_REGS[2], SAMPLE_GP_REGS[3], SAMPLE_GP_REGS[4])
    );
    assert_eq!(
        (decoded.rip, decoded.rflags),
        (0xffff_f800_1234_5678, 0x202)
    );
    assert_eq!(remaining, &wire[160..]);
    let epilog = ObSaveChunkEpilog::read_from_bytes(remaining).unwrap();
    assert_eq!(epilog.header.id, VmSaveChunkId::EPILOG);
    assert_eq!(
        (epilog.header.data_length, epilog.header._padding),
        (0, [0; 8])
    );
}
