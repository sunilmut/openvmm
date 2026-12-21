// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Core boot, time, power, crash, attestation, and VMGS wire tests.

use super::*;

fn time_response_body(flag: bool) -> Vec<u8> {
    [
        &[0u8; 4][..],
        &0x8877665544332211u64.to_le_bytes(),
        &(-123456789i64).to_le_bytes(),
        &(-480i16).to_le_bytes(),
        &[u8::from(flag), 0, 0, 0, 0, 0],
    ]
    .concat()
}

// Test: Serialize power, version, and time messages for both bool states.
// Expected: Canonical booleans, signed times, and zero padding stay exact.
#[test]
fn power_version_and_time_messages_match_wire_layouts() {
    for flag in [false, true] {
        let f = [u8::from(flag), 0];
        wire(PowerOffNotification::new(flag), &packet(1, 1, &f));
        wire(VersionResponse::new(flag), &packet(3, 1, &f));
        assert_eq!(ProtocolBool::from(flag).as_bytes(), [u8::from(flag)]);
        let resp = TimeResponse::new(0x8877665544332211, -123456789, -480, flag);
        wire(resp, &packet(3, 2, &time_response_body(flag)));
    }
    wire(
        VersionRequest::new(ProtocolVersion::NICKEL_REV2),
        &[1, 2, 1, 0, 2, 0, 4, 0],
    );
}

// Test: Serialize reset, boot finalize, event log, IPMI SEL, and log levels.
// Expected: Fixed headers and SEL record bytes match exact wire positions.
#[test]
fn boot_event_and_ipmi_messages_match_wire_layouts() {
    wire(ResetNotification::new(), &[1, 1, 2, 0]);
    wire(BiosBootFinalizeResponse::new(), &[1, 3, 3, 0]);
    wire(TimeRequest::new(), &[1, 2, 2, 0]);
    wire(
        EventLogNotification::new(EventLogId(0x44332211)),
        &[1, 1, 3, 0, 0x11, 0x22, 0x33, 0x44],
    );
    let record = std::array::from_fn(|index| index as u8 + 1);
    let body = [&[0x34u8, 0x12][..], &record].concat();
    wire(
        IpmiSelNotification::new(0x1234, record),
        &packet(1, 13, &body),
    );
    for raw in 0..=5 {
        assert_eq!(u8::from(LogLevel(raw)), raw as u8);
    }
}

// Test: Serialize VTL crash, triple-fault, and register state structures.
// Expected: Parameters, padding, and raw register bytes survive intact.
#[test]
fn vtl_crash_and_register_messages_preserve_binary_fields() {
    let parameters = [1u64, 0x102, 0x30405, 0x6070809, 0xa0b0c0d0e];
    let mut body = vec![0x11, 0x22, 0x33, 0x44, 2, 0, 0, 0, 0, 0, 0, 0];
    body.extend_from_slice(&0x8877665544332211u64.to_le_bytes());
    for value in parameters {
        body.extend_from_slice(&value.to_le_bytes());
    }
    wire(
        VtlCrashNotification::new(0x44332211, 2, 0x8877665544332211, parameters),
        &packet(1, 8, &body),
    );
    wire(
        TripleFaultNotification::new(0x44332211, TripleFaultType::UNRECOVERABLE_EXCEPTION, 5),
        &[1, 1, 9, 0, 0x11, 0x22, 0x33, 0x44, 1, 0, 0, 0, 5, 0, 0, 0],
    );
    let value = std::array::from_fn(|i| (i as u8).wrapping_mul(17));
    let expected = [&0x88776655u32.to_le_bytes()[..], &value].concat();
    wire(
        RegisterState {
            name: 0x88776655,
            value,
        },
        &expected,
    );
}

// Test: Serialize a full-size IGVM attestation request with distinct arrays.
// Expected: Page lists, sizes, agent data, and report bytes stay separated.
#[test]
fn igvm_attest_request_preserves_pages_agent_and_report_buffers() {
    let pages = std::array::from_fn(|index| 0x12345000u64 + index as u64 * 4096);
    let agent = std::array::from_fn(|index| index.wrapping_mul(17) as u8);
    let report = std::array::from_fn(|index| index.wrapping_mul(31) as u8);
    let request = IgvmAttestRequest::new(pages, 16, agent, 2048, report, 4096);
    let mut body = 16u32.to_le_bytes().to_vec();
    for page in pages {
        body.extend_from_slice(&page.to_le_bytes());
    }
    body.extend_from_slice(&2048u32.to_le_bytes());
    body.extend_from_slice(&4096u32.to_le_bytes());
    body.extend_from_slice(&agent);
    body.extend_from_slice(&report);
    wire(request, &packet(2, 8, &body));
}

// Test: Serialize VMGS device info, flush, read, and write requests.
// Expected: Request IDs, flags, 64-bit offsets, and zero padding match.
#[test]
fn vmgs_requests_preserve_flags_and_sector_ranges() {
    wire(VmgsGetDeviceInfoRequest::new(), &[1, 2, 4, 0]);
    wire(VmgsFlushRequest::new(), &[1, 2, 7, 0]);
    let mut body = [
        &[1u8, 0, 0, 0][..],
        &0x8877665544332211u64.to_le_bytes(),
        &0x44332211u32.to_le_bytes(),
        &[0; 4],
    ]
    .concat();
    let wr = VmgsWriteRequest::new(
        VmgsWriteFlags::WRITE_THROUGH,
        0x8877665544332211,
        0x44332211,
    );
    wire(wr, &packet(2, 6, &body));
    body[..4].fill(0);
    let rd = VmgsReadRequest::new(VmgsReadFlags::NONE, 0x8877665544332211, 0x44332211);
    wire(rd, &packet(2, 5, &body));
}

// Test: Serialize VMGS responses across all defined I/O status codes.
// Expected: Response IDs, status codes, and geometry fields round-trip.
#[test]
fn vmgs_responses_preserve_geometry_and_status_codes() {
    for status in 0u32..=3 {
        let s = status.to_le_bytes();
        let st = VmgsIoStatus(status);
        wire(VmgsWriteResponse::new(st), &packet(3, 6, &s));
        wire(VmgsReadResponse::new(st), &packet(3, 5, &s));
        wire(VmgsFlushResponse::new(st), &packet(3, 7, &s));
        let info = [
            &s[..],
            &0x8877665544332211u64.to_le_bytes(),
            &512u16.to_le_bytes(),
            &4096u16.to_le_bytes(),
            &8192u32.to_le_bytes(),
        ]
        .concat();
        let resp = VmgsGetDeviceInfoResponse::new(st, 0x8877665544332211, 512, 4096, 8192);
        wire(resp, &packet(3, 4, &info));
    }
}
