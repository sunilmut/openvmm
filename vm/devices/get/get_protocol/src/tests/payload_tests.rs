// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

const GUID: Guid = guid::guid!("00112233-4455-6677-8899-aabbccddeeff");
const GUID_BYTES: [u8; 16] = [
    0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

fn prefix<Message: IntoBytes + FromBytes + Immutable + KnownLayout>(
    message: Message,
    expected: &[u8],
    payload: &[u8],
) {
    wire(message, expected);
    let mut bytes = expected.to_vec();
    bytes.extend_from_slice(payload);
    let (header, remaining) = Message::read_from_prefix(&bytes).unwrap();
    assert_eq!(header.as_bytes(), expected);
    assert_eq!(remaining, payload);
}

// Test: Decode legacy and fragmented platform-settings/modify-settings headers
//       with empty, one-byte and full-size trailing binary fragments.
// Expected: Legacy/revision IDs stay distinct; lengths and END/MORE states
//       occupy the documented offsets and prefix decoding leaves all payload.
#[test]
fn settings_fragment_headers_preserve_lengths_states_and_payload_boundaries() {
    for size in [0u32, 1, 8192] {
        let payload: Vec<u8> = (0..size).map(|i| i.wrapping_mul(17) as u8).collect();
        let length = size.to_le_bytes();
        prefix(
            DevicePlatformSettingsResponseV2 {
                message_header: HeaderHostResponse::new(HostRequests::DEVICE_PLATFORM_SETTINGS_V2),
                size,
            },
            &packet(3, 18, &length),
            &payload,
        );
        prefix(
            ModifyVtl2SettingsNotification {
                message_header: HeaderGuestNotification::new(
                    GuestNotifications::MODIFY_VTL2_SETTINGS,
                ),
                size,
            },
            &packet(4, 5, &length),
            &payload,
        );
        for (state, raw) in [(LargePayloadState::END, 0u32), (LargePayloadState::MORE, 1)] {
            let mut body = length.to_vec();
            body.extend_from_slice(&raw.to_le_bytes());
            prefix(
                DevicePlatformSettingsResponseV2Rev1 {
                    message_header: HeaderHostResponse::new(
                        HostRequests::DEVICE_PLATFORM_SETTINGS_V2_REV1,
                    ),
                    size,
                    payload_state: state,
                },
                &packet(3, 27, &body),
                &payload,
            );
            prefix(
                ModifyVtl2SettingsRev1Notification {
                    message_header: HeaderGuestNotification::new(
                        GuestNotifications::MODIFY_VTL2_SETTINGS_REV1,
                    ),
                    size,
                    payload_state: state,
                },
                &packet(4, 6, &body),
                &payload,
            );
        }
    }
}

// Test: Decode GSP replies with distinct encrypted/decrypted regions and
//       serialize servicing/PCI/debug notifications with independent flags.
// Expected: Reply buffer widths/lengths and all public status flags survive;
//       packed servicing GUID, keepalive bits and timeout never overlap.
#[test]
fn protection_replies_and_servicing_notifications_preserve_binary_regions() {
    let flags = GspExtendedStatusFlags::new()
        .with_no_registry_file(true)
        .with_no_rpc_server(true)
        .with_allow_ak_cert_renewal(true);
    let mut body = 32u32.to_le_bytes().to_vec();
    body.extend_from_slice(&[0xa5; 64]);
    body.extend_from_slice(&14u32.to_le_bytes());
    wire(
        GuestStateProtectionByIdResponse {
            message_header: HeaderHostResponse::new(HostRequests::GUEST_STATE_PROTECTION_BY_ID),
            seed: GspCleartextContent {
                length: 32,
                buffer: [0xa5; 64],
            },
            extended_status_flags: flags,
        },
        &packet(3, 9, &body),
    );
    let mut body = 512u32.to_le_bytes().to_vec();
    body.extend_from_slice(&[0x5a; 512]);
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&[0x12; 64]);
    body.extend_from_slice(&32u32.to_le_bytes());
    body.extend_from_slice(&[0x34; 64]);
    body.extend_from_slice(&14u32.to_le_bytes());
    wire(
        GuestStateProtectionResponse {
            message_header: HeaderHostResponse::new(HostRequests::GUEST_STATE_PROTECTION),
            encrypted_gsp: GspCiphertextContent {
                length: 512,
                buffer: [0x5a; 512],
            },
            decrypted_gsp: [
                GspCleartextContent {
                    length: 0,
                    buffer: [0x12; 64],
                },
                GspCleartextContent {
                    length: 32,
                    buffer: [0x34; 64],
                },
            ],
            extended_status_flags: flags,
        },
        &packet(3, 17, &body),
    );
    for (nvme, mana, expected) in [
        (false, false, 0u64),
        (true, false, 1),
        (false, true, 2),
        (true, true, 3),
    ] {
        let mut body = GUID_BYTES.to_vec();
        body.extend_from_slice(&expected.to_le_bytes());
        body.extend_from_slice(&0x8877u16.to_le_bytes());
        wire(
            SaveGuestVtl2StateNotification {
                message_header: HeaderGuestNotification::new(
                    GuestNotifications::SAVE_GUEST_VTL2_STATE,
                ),
                correlation_id: GUID,
                capabilities_flags: SaveGuestVtl2StateFlags::new()
                    .with_enable_nvme_keepalive(nvme)
                    .with_enable_mana_keepalive(mana),
                timeout_hint_secs: 0x8877,
            },
            &packet(4, 2, &body),
        );
    }
    for (code, raw) in [
        (VpciDeviceNotificationCode::ENUMERATED, 1u32),
        (VpciDeviceNotificationCode::PREPARE_FOR_REMOVAL, 2),
        (VpciDeviceNotificationCode(0x88776655), 0x88776655),
    ] {
        let mut body = GUID_BYTES.to_vec();
        body.extend_from_slice(&raw.to_le_bytes());
        wire(
            VpciDeviceNotification {
                message_header: HeaderGuestNotification::new(
                    GuestNotifications::VPCI_DEVICE_NOTIFICATION,
                ),
                bus_instance_id: GUID,
                code,
            },
            &packet(4, 4, &body),
        );
    }
    wire(
        InjectDebugInterruptNotification {
            message_header: HeaderGuestNotification::new(
                GuestNotifications::INJECT_DEBUG_INTERRUPT,
            ),
            vtl: 2,
            _pad: 0,
        },
        &[1, 4, 8, 0, 2, 0],
    );
    wire(
        PostLiveMigrationNotification {
            message_header: HeaderGuestNotification::new(
                GuestNotifications::NOTIFY_POST_LIVE_MIGRATION,
            ),
        },
        &[1, 4, 9, 0],
    );
    wire(
        IgvmAttestResponse {
            message_header: HeaderHostResponse::new(HostRequests::IGVM_ATTEST),
            length: 0x88776655,
        },
        &[1, 3, 8, 0, 0x55, 0x66, 0x77, 0x88],
    );
    wire(
        BiosBootFinalizeRequest {
            message_header: HeaderHostRequest::new(HostRequests::BIOS_BOOT_FINALIZE),
            value: 0xa5,
            _pad: 0,
        },
        &[1, 2, 3, 0, 0xa5, 0],
    );
}

// Test: Encode tracing metadata with four distinct buffer descriptors, three
//       distinct activity GUIDs and high timestamp bits, plus UTF-16 logs.
// Expected: Descriptor size/offset order, GUID positions and UTF-16 units are
//       exact; prefix decoding does not consume any trailing log bytes.
#[test]
fn tracing_headers_keep_descriptors_guids_timestamps_and_utf16_units() {
    let activity = guid::guid!("fedcba98-7654-3210-0123-456789abcdef");
    let activity_bytes = [
        0x98, 0xba, 0xdc, 0xfe, 0x54, 0x76, 0x10, 0x32, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    let mut expected = vec![
        1, 5, 1, 0, 2, 0, 0, 0, 3, 0, 2, 0, 4, 0, 5, 0, 5, 0, 9, 0, 0, 0, 0, 0,
    ];
    expected.extend_from_slice(&GUID_BYTES);
    expected.extend_from_slice(&activity_bytes);
    expected.extend_from_slice(&[0; 16]);
    expected.extend_from_slice(&0xfedcba9876543210u64.to_le_bytes());
    prefix(
        TraceLoggingNotificationHeader {
            log_type: LogType::SPAN_ENTER,
            level: 5,
            flags: LogFlags::new().with_kmsg(true),
            name: TraceLoggingBufferOffset { size: 2, offset: 0 },
            target: TraceLoggingBufferOffset { size: 3, offset: 2 },
            fields: TraceLoggingBufferOffset { size: 4, offset: 5 },
            message: TraceLoggingBufferOffset { size: 5, offset: 9 },
            mbz0: 0,
            activity_id: GUID,
            related_activity_id: activity,
            correlation_id: Guid::ZERO,
            timestamp: 0xfedcba9876543210,
        },
        &expected,
        b"natgtfldshello",
    );
    let message = std::array::from_fn(|i| 0xd800u16.wrapping_add(i as u16));
    let mut body = 3u32.to_le_bytes().to_vec();
    for unit in message {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    wire(
        LogTraceNotification {
            message_header: HeaderHostNotification::new(HostNotifications::LOG_TRACE),
            level: LogLevel::WARNING,
            message,
        },
        &packet(1, 4, &body),
    );
    wire(
        LogTraceRequest {
            message_header: HeaderHostRequest::new(HostRequests::LOG_TRACE),
            level: LogLevel::WARNING,
            message,
        },
        &packet(2, 11, &body),
    );
    let mut body = 7u32.to_le_bytes().to_vec();
    body.extend_from_slice(&activity_bytes);
    body.extend_from_slice(&3u32.to_le_bytes());
    prefix(
        ActivityTraceStartRequest {
            message_header: HeaderHostRequest::new(HostRequests::ACTIVITY_TRACE_START),
            activity_class: ActivityClassId::VMGS_DEVICE_WRITE,
            related_activity_id: activity,
            size: 3,
        },
        &packet(2, 12, &body),
        &[0, 0xff, 0x80],
    );
    wire(
        ActivityTraceStartResponse {
            message_header: HeaderHostResponse::new(HostRequests::ACTIVITY_TRACE_START),
            activity_id: GUID,
        },
        &packet(3, 12, &GUID_BYTES),
    );
    let mut body = 8u32.to_le_bytes().to_vec();
    body.extend_from_slice(&GUID_BYTES);
    body.extend_from_slice(&activity_bytes);
    body.extend_from_slice(&2u32.to_le_bytes());
    body.extend_from_slice(&3u32.to_le_bytes());
    prefix(
        ActivityTraceOpRequest {
            message_header: HeaderHostRequest::new(HostRequests::ACTIVITY_TRACE_OP),
            activity_class: ActivityClassId::VMGS_DEVICE_FLUSH,
            activity_id: GUID,
            related_activity_id: activity,
            op_code: ActivityOpCode::STOP,
            size: 3,
        },
        &packet(2, 13, &body),
        &[0x80, 0xff, 0],
    );
    prefix(
        EventTraceRequest {
            message_header: HeaderHostRequest::new(HostRequests::EVENT_TRACE),
            event: EventId::VMGS_ERROR,
            size: 3,
        },
        &[1, 2, 14, 0, 3, 0, 0, 0, 3, 0, 0, 0],
        &[0xff, 0, 0x80],
    );
    wire(
        LogTraceResponse {
            message_header: HeaderHostResponse::new(HostRequests::LOG_TRACE),
        },
        &[1, 3, 11, 0],
    );
    wire(
        ActivityTraceOpResponse {
            message_header: HeaderHostResponse::new(HostRequests::ACTIVITY_TRACE_OP),
        },
        &[1, 3, 13, 0],
    );
    wire(
        EventTraceResponse {
            message_header: HeaderHostResponse::new(HostRequests::EVENT_TRACE),
        },
        &[1, 3, 14, 0],
    );
}
