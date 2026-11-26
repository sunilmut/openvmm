// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::CommandPage;
use super::CpuContextX64;
use super::GetSetVpRegisterRequest;
use super::MAX_GET_SET_VP_REGISTERS;
use super::NUM_CPUS_SUPPORTED_FOR_PER_CPU_STATE;
use super::PAGE_SIZE;
use super::SidecarCommand;
use super::required_memory;
use hvdef::HvStatus;
use test_with_tracing::test;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

const UNKNOWN_COMMAND: u32 = 0xfedc_ba98;
const SAMPLE_RAX: u64 = 0x1122_3344_5566_7788;
const SAMPLE_CR2: u64 = 0x8877_6655_4433_2211;
const INTERCEPT_FILL: u8 = 0x35;
const ERROR_BUF_FILL: u8 = 0x47;
const REQUEST_FILL: u8 = 0x59;
const RESERVED_FILL: u8 = 0x6b;
const INTERCEPT_LEN: usize = 256;
const ERROR_BUF_LEN: usize = 255;
const REQUEST_LEN: usize = 1024;
const RESERVED_LEN: usize = 1520;
const INTERCEPT_OFFSET: usize = 1040;
const ERROR_OFFSET: usize = 1296;
const REQUEST_OFFSET: usize = 1552;
const RESERVED_OFFSET: usize = 2576;
const SAMPLE_VTL: u8 = 0x11;
const SAMPLE_STATUS: u16 = 0xbeef;
const MAX_REG_BATCH_BYTES: usize = 1008;
const NODE_MEMORY_CASES: [(u32, usize); 4] = [
    (0, 4096),
    (1, 57_344),
    (2, 110_592),
    (NUM_CPUS_SUPPORTED_FOR_PER_CPU_STATE as u32, 21_303_296),
];

fn build_command_page_wire(command: u32, has_error: u8) -> [u8; PAGE_SIZE] {
    let mut wire = [0u8; PAGE_SIZE];
    wire[0..4].copy_from_slice(&command.to_le_bytes());
    wire[4] = has_error;
    wire[16..24].copy_from_slice(&SAMPLE_RAX.to_le_bytes());
    wire[48..56].copy_from_slice(&SAMPLE_CR2.to_le_bytes());
    wire[INTERCEPT_OFFSET..ERROR_OFFSET].fill(INTERCEPT_FILL);
    wire[ERROR_OFFSET] = ERROR_BUF_LEN as u8;
    wire[ERROR_OFFSET + 1..REQUEST_OFFSET].fill(ERROR_BUF_FILL);
    wire[REQUEST_OFFSET..RESERVED_OFFSET].fill(REQUEST_FILL);
    wire[RESERVED_OFFSET..PAGE_SIZE].fill(RESERVED_FILL);
    wire
}

// Test: Decode independent command-page bytes at the client/kernel ABI offsets.
// Expected: Register context, intercept, error and request regions stay
//       distinct, and an unknown command survives a byte-for-byte round trip.
#[test]
fn command_page_wire_regions_are_independent() {
    let mut wire = build_command_page_wire(UNKNOWN_COMMAND, 1);
    let mut command = CommandPage::read_from_bytes(&wire).unwrap();
    assert_eq!(command.command, SidecarCommand(UNKNOWN_COMMAND));
    assert_eq!(command.has_error, 1);
    assert_eq!(command.cpu_context.gps[CpuContextX64::RAX], SAMPLE_RAX);
    assert_eq!(command.cpu_context.gps[CpuContextX64::CR2], SAMPLE_CR2);
    assert_eq!(
        command.intercept_message.as_bytes(),
        &[INTERCEPT_FILL; INTERCEPT_LEN]
    );
    assert_eq!(command.error.len, ERROR_BUF_LEN as u8);
    assert_eq!(command.error.buf, [ERROR_BUF_FILL; ERROR_BUF_LEN]);
    assert_eq!(
        command.request_data.as_bytes(),
        &[REQUEST_FILL; REQUEST_LEN]
    );
    assert_eq!(command.reserved.as_bytes(), &[RESERVED_FILL; RESERVED_LEN]);
    assert_eq!(command.as_bytes(), &wire);

    command.command = SidecarCommand::SET_VP_REGISTERS;
    command.has_error = 0;
    wire[0..4].copy_from_slice(&SidecarCommand::SET_VP_REGISTERS.0.to_le_bytes());
    wire[4] = 0;
    assert_eq!(command.as_bytes(), &wire);
}

// Test: Decode a maximum register-batch header and size multi-VP node memory.
// Expected: Count, VTL and full status do not overlap; the shared header leaves
//       room for register records, and node sizing reserves every VP region.
#[test]
fn register_header_and_node_memory_contract() {
    let max_regs = MAX_GET_SET_VP_REGISTERS as u16;
    let [c0, c1] = max_regs.to_le_bytes();
    let [s0, s1] = SAMPLE_STATUS.to_le_bytes();
    let wire = [c0, c1, SAMPLE_VTL, 0, s0, s1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let request = GetSetVpRegisterRequest::read_from_bytes(&wire).unwrap();
    assert_eq!(request.count, max_regs);
    assert_eq!(u8::from(request.target_vtl), SAMPLE_VTL);
    assert_eq!(request.status, HvStatus(SAMPLE_STATUS));
    assert_eq!(request.as_bytes(), &wire);
    assert_eq!(
        size_of::<GetSetVpRegisterRequest>()
            + usize::from(request.count) * size_of::<hvdef::hypercall::HvRegisterAssoc>(),
        MAX_REG_BATCH_BYTES,
        "the register batch must fit the 1024-byte request region"
    );
    for (vps, expected) in NODE_MEMORY_CASES {
        assert_eq!(required_memory(vps), expected, "{vps} VPs");
    }
}
