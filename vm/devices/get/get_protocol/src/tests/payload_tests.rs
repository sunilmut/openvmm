// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Fragmented payload, GSP reply, servicing, and tracing header wire tests.

use super::*;

const GUID: Guid = guid::guid!("00112233-4455-6677-8899-aabbccddeeff");
const GUID_BYTES: [u8; 16] = [
    0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const ACTIVITY: Guid = guid::guid!("fedcba98-7654-3210-0123-456789abcdef");
const ACTIVITY_BYTES: [u8; 16] = [
    0x98, 0xba, 0xdc, 0xfe, 0x54, 0x76, 0x10, 0x32, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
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

fn check_settings_fragment_size(size: u32) {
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
            message_header: HeaderGuestNotification::new(GuestNotifications::MODIFY_VTL2_SETTINGS),
            size,
        },
        &packet(4, 5, &length),
        &payload,
    );
    for (state, raw) in [(LargePayloadState::END, 0u32), (LargePayloadState::MORE, 1)] {
        let body = [length.as_slice(), &raw.to_le_bytes()].concat();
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

fn gsp_extended_flags() -> GspExtendedStatusFlags {
    GspExtendedStatusFlags::new()
        .with_no_registry_file(true)
        .with_no_rpc_server(true)
        .with_allow_ak_cert_renewal(true)
}

// Test: Decode legacy and Rev1 platform-settings headers with payload tails.
// Expected: IDs, lengths, and END/MORE flags hold and prefix leaves payload.
#[test]
fn settings_fragment_headers_preserve_lengths_states_and_payload_boundaries() {
    for size in [0u32, 1, 8192] {
        check_settings_fragment_size(size);
    }
}

// Test: Decode GSP by-ID response with seed buffer and extended status flags.
// Expected: Seed length, bytes, and status flag bits stay exact on the wire.
#[test]
fn gsp_by_id_response_preserves_seed_and_status_flags() {
    let by_id = [&32u32.to_le_bytes()[..], &[0xa5; 64], &14u32.to_le_bytes()].concat();
    let msg = GuestStateProtectionByIdResponse {
        message_header: HeaderHostResponse::new(HostRequests::GUEST_STATE_PROTECTION_BY_ID),
        seed: GspCleartextContent {
            length: 32,
            buffer: [0xa5; 64],
        },
        extended_status_flags: gsp_extended_flags(),
    };
    wire(msg, &packet(3, 9, &by_id));
}

fn gsp_cleartext(length: u32, fill: u8) -> GspCleartextContent {
    GspCleartextContent {
        length,
        buffer: [fill; 64],
    }
}

// Test: Decode full GSP response with encrypted and two decrypted buffers.
// Expected: All three buffer lengths/contents and flags remain non-overlapping.
#[test]
fn gsp_full_response_preserves_encrypted_and_decrypted_regions() {
    let full = [
        &512u32.to_le_bytes()[..],
        &[0x5a; 512],
        &0u32.to_le_bytes(),
        &[0x12; 64],
        &32u32.to_le_bytes(),
        &[0x34; 64],
        &14u32.to_le_bytes(),
    ]
    .concat();
    let msg = GuestStateProtectionResponse {
        message_header: HeaderHostResponse::new(HostRequests::GUEST_STATE_PROTECTION),
        encrypted_gsp: GspCiphertextContent {
            length: 512,
            buffer: [0x5a; 512],
        },
        decrypted_gsp: [gsp_cleartext(0, 0x12), gsp_cleartext(32, 0x34)],
        extended_status_flags: gsp_extended_flags(),
    };
    wire(msg, &packet(3, 17, &full));
}

// Test: Serialize SaveGuestVtl2StateNotification across keepalive bit combos.
// Expected: Correlation GUID, keepalive bits, and timeout never overlap.
#[test]
fn save_guest_vtl2_state_notification_preserves_keepalive_flags() {
    for (nvme, mana, expected) in [
        (false, false, 0u64),
        (true, false, 1),
        (false, true, 2),
        (true, true, 3),
    ] {
        let body = [
            &GUID_BYTES[..],
            &expected.to_le_bytes(),
            &0x8877u16.to_le_bytes(),
        ]
        .concat();
        let flags = SaveGuestVtl2StateFlags::new()
            .with_enable_nvme_keepalive(nvme)
            .with_enable_mana_keepalive(mana);
        let msg = SaveGuestVtl2StateNotification {
            message_header: HeaderGuestNotification::new(GuestNotifications::SAVE_GUEST_VTL2_STATE),
            correlation_id: GUID,
            capabilities_flags: flags,
            timeout_hint_secs: 0x8877,
        };
        wire(msg, &packet(4, 2, &body));
    }
}

// Test: Serialize VPCI device notifications with defined and open codes.
// Expected: Bus instance GUID and notification code stay exact on the wire.
#[test]
fn vpci_device_notifications_preserve_guid_and_codes() {
    for (code, raw) in [
        (VpciDeviceNotificationCode::ENUMERATED, 1u32),
        (VpciDeviceNotificationCode::PREPARE_FOR_REMOVAL, 2),
        (VpciDeviceNotificationCode(0x88776655), 0x88776655),
    ] {
        let msg = VpciDeviceNotification {
            message_header: HeaderGuestNotification::new(
                GuestNotifications::VPCI_DEVICE_NOTIFICATION,
            ),
            bus_instance_id: GUID,
            code,
        };
        wire(
            msg,
            &packet(4, 4, &[&GUID_BYTES[..], &raw.to_le_bytes()].concat()),
        );
    }
}

// Test: Serialize debug interrupt, post-migration, attest reply, and boot req.
// Expected: Categories, IDs, padding, and 32-bit length fields match layout.
#[test]
fn debug_migration_attest_and_boot_messages_match_wire_layouts() {
    let dbg = InjectDebugInterruptNotification {
        message_header: HeaderGuestNotification::new(GuestNotifications::INJECT_DEBUG_INTERRUPT),
        vtl: 2,
        _pad: 0,
    };
    let mig = PostLiveMigrationNotification {
        message_header: HeaderGuestNotification::new(
            GuestNotifications::NOTIFY_POST_LIVE_MIGRATION,
        ),
    };
    let att = IgvmAttestResponse {
        message_header: HeaderHostResponse::new(HostRequests::IGVM_ATTEST),
        length: 0x88776655,
    };
    let boot = BiosBootFinalizeRequest {
        message_header: HeaderHostRequest::new(HostRequests::BIOS_BOOT_FINALIZE),
        value: 0xa5,
        _pad: 0,
    };
    wire(dbg, &[1, 4, 8, 0, 2, 0]);
    wire(mig, &[1, 4, 9, 0]);
    wire(att, &[1, 3, 8, 0, 0x55, 0x66, 0x77, 0x88]);
    wire(boot, &[1, 2, 3, 0, 0xa5, 0]);
}

// Test: Encode TraceLoggingNotificationHeader with descriptors and GUIDs.
// Expected: Offsets, GUIDs, and timestamp stay exact and prefix leaves tail.
#[test]
fn trace_logging_header_preserves_descriptors_guids_and_timestamp() {
    let expected = [
        &[
            1u8, 5, 1, 0, 2, 0, 0, 0, 3, 0, 2, 0, 4, 0, 5, 0, 5, 0, 9, 0, 0, 0, 0, 0,
        ][..],
        &GUID_BYTES,
        &ACTIVITY_BYTES,
        &[0; 16],
        &0xfedcba9876543210u64.to_le_bytes(),
    ]
    .concat();
    let hdr = TraceLoggingNotificationHeader {
        log_type: LogType::SPAN_ENTER,
        level: 5,
        flags: LogFlags::new().with_kmsg(true),
        name: TraceLoggingBufferOffset { size: 2, offset: 0 },
        target: TraceLoggingBufferOffset { size: 3, offset: 2 },
        fields: TraceLoggingBufferOffset { size: 4, offset: 5 },
        message: TraceLoggingBufferOffset { size: 5, offset: 9 },
        mbz0: 0,
        activity_id: GUID,
        related_activity_id: ACTIVITY,
        correlation_id: Guid::ZERO,
        timestamp: 0xfedcba9876543210,
    };
    prefix(hdr, &expected, b"natgtfldshello");
}

// Test: Encode UTF-16 LogTraceNotification and LogTraceRequest messages.
// Expected: Log level and all raw UTF-16 code units survive unchanged.
#[test]
fn utf16_log_trace_messages_preserve_code_units() {
    let message = std::array::from_fn(|i| 0xd800u16.wrapping_add(i as u16));
    let mut body = 3u32.to_le_bytes().to_vec();
    for unit in message {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    let note = LogTraceNotification {
        message_header: HeaderHostNotification::new(HostNotifications::LOG_TRACE),
        level: LogLevel::WARNING,
        message,
    };
    let req = LogTraceRequest {
        message_header: HeaderHostRequest::new(HostRequests::LOG_TRACE),
        level: LogLevel::WARNING,
        message,
    };
    let resp = LogTraceResponse {
        message_header: HeaderHostResponse::new(HostRequests::LOG_TRACE),
    };
    wire(note, &packet(1, 4, &body));
    wire(req, &packet(2, 11, &body));
    wire(resp, &[1, 3, 11, 0]);
}

// Test: Encode activity trace start request and response with payload tail.
// Expected: Activity class, GUIDs, and trailing payload bytes stay exact.
#[test]
fn activity_trace_start_messages_preserve_guids_and_tail() {
    let body = [
        &7u32.to_le_bytes()[..],
        &ACTIVITY_BYTES,
        &3u32.to_le_bytes(),
    ]
    .concat();
    let req = ActivityTraceStartRequest {
        message_header: HeaderHostRequest::new(HostRequests::ACTIVITY_TRACE_START),
        activity_class: ActivityClassId::VMGS_DEVICE_WRITE,
        related_activity_id: ACTIVITY,
        size: 3,
    };
    let resp = ActivityTraceStartResponse {
        message_header: HeaderHostResponse::new(HostRequests::ACTIVITY_TRACE_START),
        activity_id: GUID,
    };
    prefix(req, &packet(2, 12, &body), &[0, 0xff, 0x80]);
    wire(resp, &packet(3, 12, &GUID_BYTES));
}

// Test: Encode activity op trace request and response with payload tail.
// Expected: Activity class, GUIDs, opcode, and trailing payload stay exact.
#[test]
fn activity_op_trace_messages_preserve_guids_and_tail() {
    let op_body = [
        &8u32.to_le_bytes()[..],
        &GUID_BYTES,
        &ACTIVITY_BYTES,
        &2u32.to_le_bytes(),
        &3u32.to_le_bytes(),
    ]
    .concat();
    let op_req = ActivityTraceOpRequest {
        message_header: HeaderHostRequest::new(HostRequests::ACTIVITY_TRACE_OP),
        activity_class: ActivityClassId::VMGS_DEVICE_FLUSH,
        activity_id: GUID,
        related_activity_id: ACTIVITY,
        op_code: ActivityOpCode::STOP,
        size: 3,
    };
    let op_resp = ActivityTraceOpResponse {
        message_header: HeaderHostResponse::new(HostRequests::ACTIVITY_TRACE_OP),
    };
    prefix(op_req, &packet(2, 13, &op_body), &[0x80, 0xff, 0]);
    wire(op_resp, &[1, 3, 13, 0]);
}

// Test: Encode event trace request and response with trailing payload bytes.
// Expected: Event ID, payload length, and response header match wire layout.
#[test]
fn event_trace_messages_preserve_id_and_tail() {
    let ev_req = EventTraceRequest {
        message_header: HeaderHostRequest::new(HostRequests::EVENT_TRACE),
        event: EventId::VMGS_ERROR,
        size: 3,
    };
    let ev_resp = EventTraceResponse {
        message_header: HeaderHostResponse::new(HostRequests::EVENT_TRACE),
    };
    prefix(
        ev_req,
        &[1, 2, 14, 0, 3, 0, 0, 0, 3, 0, 0, 0],
        &[0xff, 0, 0x80],
    );
    wire(ev_resp, &[1, 3, 14, 0]);
}
