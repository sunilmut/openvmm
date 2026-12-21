// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Crash-dump protocol negotiation, write, and completion wire tests.

use super::*;
use crate::crash::*;

const ACTIVITY: Guid = guid::guid!("00112233-4455-6677-8899-aabbccddeeff");

const CONFIG_CASES: &[(MessageType, u64, MessageType, u64)] = &[
    (
        MessageType::REQUEST_GET_WINDOWS_DUMP_CONFIG_V1,
        2,
        MessageType::RESPONSE_GET_WINDOWS_DUMP_CONFIG_V1,
        0x10002,
    ),
    (
        MessageType::REQUEST_GET_NIX_DUMP_CONFIG_V1,
        0x102,
        MessageType::RESPONSE_GET_NIX_DUMP_CONFIG_V1,
        0x10102,
    ),
];

const START_WRITE_CASES: &[(MessageType, u64, MessageType, u64, MessageType, u64)] = &[
    (
        MessageType::REQUEST_WINDOWS_DUMP_START_V1,
        3,
        MessageType::RESPONSE_WINDOWS_DUMP_START_V1,
        0x10003,
        MessageType::RESPONSE_WINDOWS_DUMP_WRITE_V1,
        0x10004,
    ),
    (
        MessageType::REQUEST_NIX_DUMP_START_V1,
        0x103,
        MessageType::RESPONSE_NIX_DUMP_START_V1,
        0x10103,
        MessageType::RESPONSE_NIX_DUMP_WRITE_V1,
        0x10104,
    ),
];

const WRITE_COMPLETE_CASES: &[(MessageType, u64, MessageType, u64)] = &[
    (
        MessageType::REQUEST_WINDOWS_DUMP_WRITE_V1,
        4,
        MessageType::REQUEST_WINDOWS_DUMP_COMPLETE_V1,
        5,
    ),
    (
        MessageType::REQUEST_NIX_DUMP_WRITE_V1,
        0x104,
        MessageType::REQUEST_NIX_DUMP_COMPLETE_V1,
        0x105,
    ),
];

fn header(kind: MessageType) -> Header {
    Header {
        activity_id: ACTIVITY,
        message_type: kind,
    }
}

fn frame(kind: u64, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![
        0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];
    bytes.extend_from_slice(&kind.to_le_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn assert_config_reply(resp: MessageType, resp_id: u64, dump_type: DumpType, raw: u32) {
    let body = [
        0x8877665544332211u64.to_le_bytes().as_slice(),
        &raw.to_le_bytes(),
    ]
    .concat();
    let msg = DumpConfigResponseV1 {
        header: header(resp),
        config: ConfigV1 {
            max_dump_size: 0x8877665544332211,
            dump_type,
        },
    };
    wire(msg, &frame(resp_id, &body));
}

// Test: Encode crash capability requests and responses with reserved bits.
// Expected: Message IDs, capability flags, and reserved bits stay exact.
#[test]
fn crash_capabilities_preserve_reserved_bits() {
    let req = DumpCapabilitiesRequestV1 {
        header: header(MessageType::REQUEST_GET_CAPABILITIES_V1),
    };
    wire(req, &frame(1, &[]));
    for raw in [0u64, 1, 2, 3, 0x8000000000000003] {
        let caps = Capabilities::from_bits(raw);
        assert_eq!(caps.windows_config_v1(), raw & 1 != 0);
        assert_eq!(caps.linux_config_v1(), raw & 2 != 0);
        let msg = DumpCapabilitiesResponseV1 {
            header: header(MessageType::RESPONSE_GET_CAPABILITIES_V1),
            capabilities: caps,
        };
        wire(msg, &frame(0x10001, &raw.to_le_bytes()));
        assert_eq!(caps.with_linux_config_v1(false).into_bits(), raw & !2);
    }
}

// Test: Encode Windows and Linux dump config requests and responses.
// Expected: Platform IDs, 64-bit dump sizes, and open dump types survive.
#[test]
fn crash_config_preserves_platform_ids_and_dump_types() {
    for &(req, req_id, resp, resp_id) in CONFIG_CASES {
        let req_msg = DumpConfigRequestV1 {
            header: header(req),
        };
        wire(req_msg, &frame(req_id, &[]));
        for (dump_type, raw) in [
            (DumpType::NONE, 0u32),
            (DumpType::ELF, 1),
            (DumpType::KDUMP, 2),
            (DumpType(0x88776655), 0x88776655),
        ] {
            assert_config_reply(resp, resp_id, dump_type, raw);
        }
    }
}

// Test: Encode dump start and write status replies with signed HRESULTs.
// Expected: Both Windows and Linux IDs keep full signed 32-bit status values.
#[test]
fn crash_start_and_write_responses_preserve_signed_status() {
    for &(req, req_id, resp, resp_id, write_resp, write_id) in START_WRITE_CASES {
        let req_msg = DumpStartRequestV1 {
            header: header(req),
        };
        wire(req_msg, &frame(req_id, &[]));
        for status in [0i32, -1, i32::MIN, 0x12345678] {
            let bytes = status.to_le_bytes();
            wire(
                DumpStartResponseV1 {
                    header: header(resp),
                    status,
                },
                &frame(resp_id, &bytes),
            );
            wire(
                DumpWriteResponseV1 {
                    header: header(write_resp),
                    status,
                },
                &frame(write_id, &bytes),
            );
        }
    }
}

// Test: Encode dump write requests and unknown raw message types.
// Expected: 64-bit offsets, sizes, and unknown types round-trip cleanly.
#[test]
fn crash_write_requests_preserve_offsets_and_sizes() {
    wire(
        header(MessageType(0xfedcba9876543210)),
        &frame(0xfedcba9876543210, &[]),
    );
    for &(write_kind, write_id, _, _) in WRITE_COMPLETE_CASES {
        for size in [0u32, 16384, u32::MAX] {
            let body = [
                0xfedcba9876543210u64.to_le_bytes().as_slice(),
                &size.to_le_bytes(),
            ]
            .concat();
            let msg = DumpWriteRequestV1 {
                header: header(write_kind),
                offset: 0xfedcba9876543210,
                size,
            };
            wire(msg, &frame(write_id, &body));
        }
    }
}

// Test: Encode dump completion requests with full 256-byte binary banners.
// Expected: Major/minor versions, banners, and VTL stay packed without pad.
#[test]
fn crash_completion_preserves_binary_banners_and_vtl() {
    let banner = std::array::from_fn(|i| i as u8);
    let mut body = [0x88776655u32.to_le_bytes(), 0x44332211u32.to_le_bytes()].concat();
    body.extend_from_slice(&banner);
    body.push(0xa5);
    let info = CompletionInfoV1 {
        major_version: 0x88776655,
        minor_version: 0x44332211,
        version_banner: banner,
        vtl: 0xa5,
    };
    for &(_, _, complete_kind, complete_id) in WRITE_COMPLETE_CASES {
        let msg = DumpCompleteRequestV1 {
            header: header(complete_kind),
            info,
        };
        wire(msg, &frame(complete_id, &body));
    }
}
