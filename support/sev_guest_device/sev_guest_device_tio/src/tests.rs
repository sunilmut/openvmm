// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;
use zerocopy::FromZeros;

const TDI_INFO_RSP_SIZE: usize = size_of::<TioMsgTdiInfoRsp>();
const MMIO_VALIDATE_REQ_SIZE: usize = size_of::<TioMsgMmioValidateReq>();
const DIGEST_LEN: usize = 48;

const STATUS_DEVICE_ID: u16 = 0x8137;
const ATTEST_DEVICE_ID: u16 = 0x1234;
const MEAS_DIGEST_INFO: u32 = 0x1020_3040;
const LOCK_FLAGS: u32 = 0x5060_7080;
const SPDM_ALGOS: u64 = 0xfedc_ba98_7654_3210;
const CERTS_DIGEST_FILL: u8 = 0x31;
const MEAS_DIGEST_FILL: u8 = 0x52;
const REPORT_DIGEST_FILL: u8 = 0x73;
const TDI_REPORT_COUNT: u64 = 0x8877_6655_4433_2211;

const MMIO_DEVICE_ID: u16 = 0x3412;
const MMIO_SUBRANGE_BASE: u64 = 0x0012_3456_789a_b000;
const MMIO_PAGE_COUNT: u32 = 0x0001_0203;
const MMIO_RANGE_OFFSET: u32 = 0x0004_0506;
const MMIO_RANGE_ID: u16 = 0x7856;
const VALIDATED_BIT: u8 = 1 << 0;
const FORCE_VALIDATED_BIT: u8 = 1 << 1;

// Test: Decode firmware TDI_INFO responses, including unknown 16-bit statuses.
// Expected: Firmware success, invalid, and unbound remain distinct; unknown
//       values are rejected without truncating them to a known status.
#[test]
fn tdi_info_status_from_wire() {
    for (raw, expected) in [
        (
            TioMsgTdiStatus::Success as u16,
            Some(TioMsgTdiStatus::Success),
        ),
        (
            TioMsgTdiStatus::Invalid as u16,
            Some(TioMsgTdiStatus::Invalid),
        ),
        (
            TioMsgTdiStatus::Unbound as u16,
            Some(TioMsgTdiStatus::Unbound),
        ),
        (3, None),
        (0x100, None),
        (0x101, None),
        (0x102, None),
        (u16::MAX, None),
    ] {
        let mut bytes = [0; TDI_INFO_RSP_SIZE];
        bytes[..2].copy_from_slice(&STATUS_DEVICE_ID.to_le_bytes());
        bytes[2..4].copy_from_slice(&raw.to_le_bytes());
        let response = TioMsgTdiInfoRsp::read_from_bytes(&bytes).unwrap();
        assert_eq!(response.guest_device_id, STATUS_DEVICE_ID);
        assert_eq!(TioMsgTdiStatus::from_u16(response.tdi_status), expected);
        assert_eq!(response.as_bytes(), bytes);
    }
}

// Test: Decode distinct TDI_INFO digests, algorithm fields, and a full-width
//       report counter from an independently constructed firmware response.
// Expected: Adjacent 48-byte digests and the trailing counter stay distinct.
#[test]
fn tdi_info_attestation_fields_from_wire() {
    let mut bytes = [0; TDI_INFO_RSP_SIZE];
    bytes[..2].copy_from_slice(&ATTEST_DEVICE_ID.to_le_bytes());
    bytes[16..20].copy_from_slice(&MEAS_DIGEST_INFO.to_le_bytes());
    bytes[20..24].copy_from_slice(&LOCK_FLAGS.to_le_bytes());
    bytes[24..32].copy_from_slice(&SPDM_ALGOS.to_le_bytes());
    bytes[32..80].fill(CERTS_DIGEST_FILL);
    bytes[80..128].fill(MEAS_DIGEST_FILL);
    bytes[128..176].fill(REPORT_DIGEST_FILL);
    bytes[176..184].copy_from_slice(&TDI_REPORT_COUNT.to_le_bytes());
    let response = TioMsgTdiInfoRsp::read_from_bytes(&bytes).unwrap();
    assert_eq!(response.guest_device_id, ATTEST_DEVICE_ID);
    assert_eq!(response.meas_digest_info, MEAS_DIGEST_INFO);
    assert_eq!(response.lock_flags, LOCK_FLAGS);
    assert_eq!(response.spdm_algos, SPDM_ALGOS);
    assert_eq!(response.certs_digest, [CERTS_DIGEST_FILL; DIGEST_LEN]);
    assert_eq!(response.meas_digest, [MEAS_DIGEST_FILL; DIGEST_LEN]);
    assert_eq!(
        response.interface_report_digest,
        [REPORT_DIGEST_FILL; DIGEST_LEN]
    );
    assert_eq!(response.tdi_report_count, TDI_REPORT_COUNT);
    assert_eq!(response.as_bytes(), bytes);
}

// Test: Serialize MMIO validation requests for all independent force/validated
//       combinations with a high GPA, nonzero offset, and distinct range ID.
// Expected: Flags use separate low bits, page count and offset are distinct,
//       and all reserved wire bytes remain zero.
#[test]
fn mmio_validation_request_wire_fields() {
    for (validated, force, expected_flags) in [
        (false, false, 0),
        (true, false, VALIDATED_BIT),
        (false, true, FORCE_VALIDATED_BIT),
        (true, true, VALIDATED_BIT | FORCE_VALIDATED_BIT),
    ] {
        let mut request = TioMsgMmioValidateReq::new_zeroed();
        request.guest_device_id = MMIO_DEVICE_ID;
        request.subrange_base = MMIO_SUBRANGE_BASE;
        request.subrange_page_count = MMIO_PAGE_COUNT;
        request.range_offset = MMIO_RANGE_OFFSET;
        request.range_id = MMIO_RANGE_ID;
        request.validated_flags = TioMsgMmioValidateReqFlags::new()
            .with_validated(validated)
            .with_force_validated(force);
        let mut expected = [0; MMIO_VALIDATE_REQ_SIZE];
        expected[..2].copy_from_slice(&MMIO_DEVICE_ID.to_le_bytes());
        expected[16..24].copy_from_slice(&MMIO_SUBRANGE_BASE.to_le_bytes());
        expected[24..28].copy_from_slice(&MMIO_PAGE_COUNT.to_le_bytes());
        expected[28..32].copy_from_slice(&MMIO_RANGE_OFFSET.to_le_bytes());
        expected[32] = expected_flags;
        expected[34..36].copy_from_slice(&MMIO_RANGE_ID.to_le_bytes());
        assert_eq!(request.as_bytes(), expected);
    }
}
