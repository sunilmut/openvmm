// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::crash::*;
use test_with_tracing::test;

const ACTIVITY: Guid = guid::guid!("00112233-4455-6677-8899-aabbccddeeff");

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

// Test: Encode crash negotiation requests and replies with independent GUID,
//       capability, dump-type and signed HRESULT fixtures.
// Expected: Both platform variants retain their 64-bit message identity,
//       reserved capability bits, packed config widths and negative status.
#[test]
fn crash_negotiation_preserves_capabilities_configuration_and_status() {
    wire(
        DumpCapabilitiesRequestV1 {
            header: header(MessageType::REQUEST_GET_CAPABILITIES_V1),
        },
        &frame(1, &[]),
    );
    for raw in [0u64, 1, 2, 3, 0x8000000000000003] {
        let capabilities = Capabilities::from_bits(raw);
        assert_eq!(capabilities.windows_config_v1(), raw & 1 != 0);
        assert_eq!(capabilities.linux_config_v1(), raw & 2 != 0);
        wire(
            DumpCapabilitiesResponseV1 {
                header: header(MessageType::RESPONSE_GET_CAPABILITIES_V1),
                capabilities,
            },
            &frame(0x10001, &raw.to_le_bytes()),
        );
        assert_eq!(
            capabilities.with_linux_config_v1(false).into_bits(),
            raw & !2
        );
    }
    for (request, request_id, response, response_id) in [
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
    ] {
        wire(
            DumpConfigRequestV1 {
                header: header(request),
            },
            &frame(request_id, &[]),
        );
        for (dump_type, raw) in [
            (DumpType::NONE, 0u32),
            (DumpType::ELF, 1),
            (DumpType::KDUMP, 2),
            (DumpType(0x88776655), 0x88776655),
        ] {
            let mut body = 0x8877665544332211u64.to_le_bytes().to_vec();
            body.extend_from_slice(&raw.to_le_bytes());
            wire(
                DumpConfigResponseV1 {
                    header: header(response),
                    config: ConfigV1 {
                        max_dump_size: 0x8877665544332211,
                        dump_type,
                    },
                },
                &frame(response_id, &body),
            );
        }
    }
    for (request, request_id, response, response_id, write, write_id) in [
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
    ] {
        wire(
            DumpStartRequestV1 {
                header: header(request),
            },
            &frame(request_id, &[]),
        );
        for status in [0i32, -1, i32::MIN, 0x12345678] {
            wire(
                DumpStartResponseV1 {
                    header: header(response),
                    status,
                },
                &frame(response_id, &status.to_le_bytes()),
            );
            wire(
                DumpWriteResponseV1 {
                    header: header(write),
                    status,
                },
                &frame(write_id, &status.to_le_bytes()),
            );
        }
    }
}

// Test: Encode dump write offsets and completion banners for both operating
//       system variants, including unknown message types in raw headers.
// Expected: Addresses keep high bits, full payload sizes are not truncated,
//       all 256 banner bytes survive and packed completion adds no padding.
#[test]
fn crash_write_and_completion_preserve_widths_and_binary_banners() {
    wire(
        header(MessageType(0xfedcba9876543210)),
        &frame(0xfedcba9876543210, &[]),
    );
    for (write, write_id, complete, complete_id) in [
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
    ] {
        for size in [0u32, 16384, u32::MAX] {
            let mut body = 0xfedcba9876543210u64.to_le_bytes().to_vec();
            body.extend_from_slice(&size.to_le_bytes());
            wire(
                DumpWriteRequestV1 {
                    header: header(write),
                    offset: 0xfedcba9876543210,
                    size,
                },
                &frame(write_id, &body),
            );
        }
        let banner = std::array::from_fn(|i| i as u8);
        let mut body = 0x88776655u32.to_le_bytes().to_vec();
        body.extend_from_slice(&0x44332211u32.to_le_bytes());
        body.extend_from_slice(&banner);
        body.push(0xa5);
        wire(
            DumpCompleteRequestV1 {
                header: header(complete),
                info: CompletionInfoV1 {
                    major_version: 0x88776655,
                    minor_version: 0x44332211,
                    version_banner: banner,
                    vtl: 0xa5,
                },
            },
            &frame(complete_id, &body),
        );
    }
}
