// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral unit tests for VMBus version, message, and protocol parsing.

use super::*;
use protocol::*;
use zerocopy::FromBytes;

const TL_ENDPOINT: Guid = guid::guid!("01234567-89ab-cdef-0123-456789abcdef");
const TL_SERVICE: Guid = guid::guid!("fedcba98-7654-3210-fedc-ba9876543210");
const TL_SILO: Guid = guid::guid!("11223344-5566-7788-99aa-bbccddeeff00");
const TL_CONNECT_WIRE: [u8; 56] = [
    21, 0, 0, 0, 0, 0, 0, 0, 0x67, 0x45, 0x23, 0x01, 0xab, 0x89, 0xef, 0xcd, 0x01, 0x23, 0x45,
    0x67, 0x89, 0xab, 0xcd, 0xef, 0x98, 0xba, 0xdc, 0xfe, 0x54, 0x76, 0x10, 0x32, 0xfe, 0xdc, 0xba,
    0x98, 0x76, 0x54, 0x32, 0x10, 0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb,
    0xcc, 0xdd, 0xee, 0xff, 0x00,
];

fn tl_connect_request() -> TlConnectRequest2 {
    TlConnectRequest2 {
        base: TlConnectRequest {
            endpoint_id: TL_ENDPOINT,
            service_id: TL_SERVICE,
        },
        silo_id: TL_SILO,
    }
}

fn version(version: Version, feature_flags: FeatureFlags) -> Option<VersionInfo> {
    Some(VersionInfo {
        version,
        feature_flags,
    })
}

fn sample_open_channel() -> OpenChannel {
    OpenChannel {
        channel_id: ChannelId(5),
        open_id: 17,
        ring_buffer_gpadl_id: GpadlId(9),
        target_vp: 0,
        downstream_ring_buffer_page_offset: 2,
        user_data: UserDefinedData::default(),
    }
}

fn build_full_gpadl_messages() -> (OutgoingMessage, OutgoingMessage, Vec<u8>) {
    let header_pfns = GpadlHeader::MAX_DATA_VALUES - 1;
    let page_count = header_pfns + GpadlBody::MAX_DATA_VALUES;
    let mut ranges = Vec::new();
    ranges.extend_from_slice(&(page_count as u32 * 4096).to_le_bytes());
    ranges.extend_from_slice(&0u32.to_le_bytes());
    for index in 0..page_count {
        let pfn = 0x1_0000_0000 + index as u64 * 3;
        ranges.extend_from_slice(&pfn.to_le_bytes());
    }
    let split = (header_pfns + 1) * size_of::<u64>();
    let header = OutgoingMessage::with_data(
        &GpadlHeader {
            channel_id: ChannelId(37),
            gpadl_id: GpadlId(0x8765_4321),
            len: ranges.len().try_into().unwrap(),
            count: 1,
        },
        &ranges[..split],
    );
    let body = OutgoingMessage::with_data(
        &GpadlBody {
            rsvd: 0,
            gpadl_id: GpadlId(0x8765_4321),
        },
        &ranges[split..],
    );
    (header, body, ranges)
}

fn control_packets() -> [(OutgoingMessage, MessageType, bool); 5] {
    [
        (
            OutgoingMessage::with_data(
                &ModifyConnection {
                    parent_to_child_monitor_page_gpa: 0x1234_5678_9abc_d000,
                    child_to_parent_monitor_page_gpa: 0xfedc_ba98_7654_3000,
                },
                &[0xde, 0xad],
            ),
            MessageType::MODIFY_CONNECTION,
            false,
        ),
        (
            OutgoingMessage::with_data(
                &ModifyConnectionResponse {
                    connection_state: ConnectionState::FAILED_LOW_RESOURCES,
                },
                &[0xde, 0xad],
            ),
            MessageType::MODIFY_CONNECTION_RESPONSE,
            false,
        ),
        (
            OutgoingMessage::with_data(&Pause, &[0xde, 0xad]),
            MessageType::PAUSE,
            true,
        ),
        (
            OutgoingMessage::with_data(&PauseResponse, &[0xde, 0xad]),
            MessageType::PAUSE_RESPONSE,
            true,
        ),
        (
            OutgoingMessage::with_data(&Resume, &[0xde, 0xad]),
            MessageType::RESUME,
            true,
        ),
    ]
}

fn assert_control_packet_parsed(
    packet: &OutgoingMessage,
    kind: MessageType,
    needs_pause: bool,
    connected: Option<VersionInfo>,
) {
    let tail = match Message::parse(packet.data(), connected).unwrap() {
        Message::ModifyConnection(v, tail) => {
            assert_eq!(kind, MessageType::MODIFY_CONNECTION);
            assert_eq!(v.parent_to_child_monitor_page_gpa, 0x1234_5678_9abc_d000);
            assert_eq!(v.child_to_parent_monitor_page_gpa, 0xfedc_ba98_7654_3000);
            tail
        }
        Message::ModifyConnectionResponse(v, tail) => {
            assert_eq!(kind, MessageType::MODIFY_CONNECTION_RESPONSE);
            assert_eq!(v.connection_state, ConnectionState::FAILED_LOW_RESOURCES);
            tail
        }
        Message::Pause(_, tail) => {
            assert_eq!(kind, MessageType::PAUSE);
            tail
        }
        Message::PauseResponse(_, tail) => {
            assert_eq!(kind, MessageType::PAUSE_RESPONSE);
            tail
        }
        Message::Resume(_, tail) => {
            assert_eq!(kind, MessageType::RESUME);
            tail
        }
        other => panic!("unexpected control packet: {other:?}"),
    };
    assert_eq!(tail, &[0xde, 0xad]);
    let body_size = if needs_pause {
        0
    } else if kind == MessageType::MODIFY_CONNECTION {
        16
    } else {
        1
    };
    for len in 8..8 + body_size {
        assert!(matches!(
            Message::parse(&packet.data()[..len], connected),
            Err(ParseError::MessageTooSmall(Some(actual))) if actual == kind
        ));
    }
}

// Test: Parse version constraints across numeric boundaries and invalid text.
// Expected: Valid components retain all 16 bits; invalid text fails naming
//       the original input instead of silently choosing a version.
#[test]
fn version_constraints_validate_both_components() {
    for (text, expected) in [
        ("0.13", 13),
        ("5.3", 0x0005_0003),
        ("65535.65535", u32::MAX),
        ("0.0", 0),
    ] {
        assert_eq!(parse_vmbus_version(text).unwrap(), expected);
    }
    for text in [
        "", "5", ".3", "5.", "5.3.1", "-1.0", "0.-1", "65536.0", "0.65536", " 5.3", "5.3 ",
    ] {
        assert_eq!(
            parse_vmbus_version(text).unwrap_err(),
            format!("invalid vmbus version '{text}'")
        );
    }
}

// Test: Intersect peer feature capabilities and propagate version limits.
// Expected: Only common bits survive, union retains advertised bits, and a
//       version-only limit enables no unnegotiated feature flags.
#[test]
fn negotiated_feature_constraints_preserve_capability_sets() {
    let advertised = FeatureFlags::from(0x8000_0055);
    let requested = FeatureFlags::from(0x8000_0066);
    let negotiated = advertised & requested;
    assert_eq!(negotiated.into_bits(), 0x8000_0044);
    assert!(!advertised.contains(requested));
    assert!(advertised.contains(negotiated));
    assert!(advertised.contains(FeatureFlags::new()));
    assert_eq!((advertised | requested).into_bits(), 0x8000_0077);
    let mut limited = requested;
    limited &= advertised;
    let max = MaxVersionInfo::from(VersionInfo {
        version: Version::Copper,
        feature_flags: limited,
    });
    assert_eq!((max.version, max.feature_flags), (0x0006_0000, negotiated));
    let version_only = MaxVersionInfo::new(max.version);
    assert_eq!(version_only.version, max.version);
    assert_eq!(version_only.feature_flags.into_bits(), 0);
}

// Test: Import opaque outgoing messages at the SynIC payload-size boundary.
// Expected: Valid bytes survive verbatim, oversized input fails, and equality
//       distinguishes payload changes as well as message length.
#[test]
fn outgoing_message_import_enforces_capacity_and_wire_equality() {
    for length in [0, HEADER_SIZE, MAX_MESSAGE_SIZE] {
        let bytes: Vec<_> = (0..length).map(|i| i as u8).collect();
        let message = OutgoingMessage::from_message(&bytes).unwrap();
        assert_eq!(message.data(), bytes);
        assert_eq!(message, OutgoingMessage::from_message(&bytes).unwrap());
        let mut changed = bytes.clone();
        if let Some(first) = changed.first_mut() {
            *first ^= 0xff;
            assert_ne!(message, OutgoingMessage::from_message(&changed).unwrap());
        }
        if length < MAX_MESSAGE_SIZE {
            changed.push(0);
            assert_ne!(message, OutgoingMessage::from_message(&changed).unwrap());
        }
    }
    let error = OutgoingMessage::from_message(&[0; MAX_MESSAGE_SIZE + 1]).unwrap_err();
    assert_eq!(
        error.to_string(),
        "a synic message exceeds the maximum length"
    );
}

// Test: Parse channel-close packets, truncated buffers, and unknown types.
// Expected: Valid packets round-trip, truncation reports missing header/body,
//       and disconnected or unknown message types return InvalidMessageType.
#[test]
fn message_parser_distinguishes_truncation_from_unsupported_messages() {
    let message = OutgoingMessage::new(&CloseChannel {
        channel_id: ChannelId(42),
    });
    let connected = version(Version::V1, FeatureFlags::new());
    let header = MessageHeader::read_from_prefix(message.data()).unwrap().0;
    assert_eq!(header.message_type(), MessageType::CLOSE_CHANNEL);
    assert!(matches!(
        Message::parse(message.data(), connected).unwrap(),
        Message::CloseChannel(c, t) if c.channel_id == ChannelId(42) && t.is_empty()
    ));
    for len in 0..message.data().len() {
        let expected = (len >= HEADER_SIZE).then_some(MessageType::CLOSE_CHANNEL);
        assert!(matches!(
            Message::parse(&message.data()[..len], connected),
            Err(ParseError::MessageTooSmall(kind)) if kind == expected
        ));
    }
    assert!(matches!(
        Message::parse(message.data(), None),
        Err(ParseError::InvalidMessageType(MessageType::CLOSE_CHANNEL))
    ));
    let unknown = MessageHeader::new(MessageType(0xffff));
    assert!(matches!(
        Message::parse(unknown.as_bytes(), connected),
        Err(ParseError::InvalidMessageType(MessageType(0xffff)))
    ));
}

// Test: Upgrade InitiateContact to InitiateContact2 and parse before connect.
// Expected: Legacy fields survive, client_id defaults to zero, and packet size
//       selects the matching variant with no negotiated version.
#[test]
fn initiate_contact_upgrades_preserve_fields_and_parse_by_size() {
    let base = InitiateContact {
        version_requested: 0x60000,
        target_message_vp: 7,
        interrupt_page_or_target_info: 0x1234,
        parent_to_child_monitor_page_gpa: 0x5000,
        child_to_parent_monitor_page_gpa: 0x6000,
    };
    let extended = InitiateContact2::from(base);
    assert_eq!(
        (extended.initiate_contact, extended.client_id),
        (base, Guid::ZERO)
    );
    assert!(matches!(
        Message::parse(OutgoingMessage::new(&base).data(), None).unwrap(),
        Message::InitiateContact(v, rest) if v == base && rest.is_empty()
    ));
    assert!(matches!(
        Message::parse(OutgoingMessage::new(&extended).data(), None).unwrap(),
        Message::InitiateContact2(v, rest) if v == extended && rest.is_empty()
    ));
}

// Test: Upgrade VersionResponse across V1/V2/V3 and parse before negotiation.
// Expected: Extension fields initialize to zero and packet size selects the
//       exact response variant without a known negotiated version.
#[test]
fn version_response_upgrades_preserve_fields_and_parse_by_size() {
    let r1 = VersionResponse {
        version_supported: 1,
        connection_state: ConnectionState::SUCCESSFUL,
        padding: 0,
        selected_version_or_connection_id: 0x123456,
    };
    let r2 = VersionResponse2::from(r1);
    let r3 = VersionResponse3::from(r2);
    assert_eq!(r3, VersionResponse3::from(r1));
    assert_eq!((r2.version_response, r2.supported_features), (r1, 0));
    assert_eq!(r3.parent_to_child_monitor_page_gpa, 0);
    assert_eq!(r3.child_to_parent_monitor_page_gpa, 0);
    assert!(matches!(
        Message::parse(OutgoingMessage::new(&r1).data(), None).unwrap(),
        Message::VersionResponse(v, rest) if v == r1 && rest.is_empty()
    ));
    assert!(matches!(
        Message::parse(OutgoingMessage::new(&r2).data(), None).unwrap(),
        Message::VersionResponse2(v, rest) if v == r2 && rest.is_empty()
    ));
    assert!(matches!(
        Message::parse(OutgoingMessage::new(&r3).data(), None).unwrap(),
        Message::VersionResponse3(v, rest) if v == r3 && rest.is_empty()
    ));
}

// Test: Verify OpenChannel2 defaults, ConnectionId VTL encoding, and VP check.
// Expected: Extension fields default to zero, VTL bits shift into ConnectionId,
//       and disabling interrupts is distinct from targeting VP zero.
#[test]
fn channel_open_connection_id_and_vp_disable_semantics() {
    let base = sample_open_channel();
    let extended = OpenChannel2::from(base);
    assert_eq!(extended.open_channel, base);
    assert_eq!(
        (
            extended.connection_id,
            extended.event_flag,
            extended.flags.into_bits()
        ),
        (0, 0, 0)
    );
    for (vtl, expected) in [
        (hvdef::Vtl::Vtl0, 0x2005),
        (hvdef::Vtl::Vtl1, 0x12005),
        (hvdef::Vtl::Vtl2, 0x22005),
    ] {
        assert_eq!(ConnectionId::new(5, vtl, 2).0, expected);
    }
    assert_eq!(vp_index_if_enabled(0), Some(0));
    assert_eq!(vp_index_if_enabled(u32::MAX - 1), Some(u32::MAX - 1));
    assert_eq!(vp_index_if_enabled(VP_INDEX_DISABLE_INTERRUPT), None);
}

// Test: Parse OpenChannel2 under negotiated and unnegotiated signal features.
// Expected: Either signal/redirect feature parses OpenChannel2; without them
//       parsing falls back to OpenChannel with the 8 extension bytes trailing.
#[test]
fn open_channel_parser_follows_negotiated_signal_features() {
    let base = sample_open_channel();
    let mut extended = OpenChannel2::from(base);
    extended.connection_id = ConnectionId::new(5, hvdef::Vtl::Vtl2, 2).0;
    extended.event_flag = 123;
    extended.flags = OpenChannelFlags::new().with_redirect_interrupt(true);
    let packet = OutgoingMessage::new(&extended);
    for features in [
        FeatureFlags::new().with_guest_specified_signal_parameters(true),
        FeatureFlags::new().with_channel_interrupt_redirection(true),
    ] {
        assert!(matches!(
            Message::parse(packet.data(), version(Version::Copper, features)).unwrap(),
            Message::OpenChannel2(v, rest) if v == extended && rest.is_empty()
        ));
    }
    let plain = version(Version::Copper, FeatureFlags::new());
    assert!(matches!(
        Message::parse(packet.data(), plain).unwrap(),
        Message::OpenChannel(v, rest) if v == base && rest.len() == 8
    ));
}

// Test: Access named-pipe offer parameters in the shared user-defined buffer.
// Expected: Typed mutations land at wire offsets, bytes round-trip, and Debug
//       formatting distinguishes all-zero from nonzero buffers.
#[test]
fn pipe_offer_views_preserve_wire_layout_and_diagnostics() {
    let mut data = UserDefinedData::default();
    assert_eq!(format!("{data:?}"), "UserDefinedData([<all-zeroes>])");
    let payload: [u8; 112] = std::array::from_fn(|i| i as u8);
    {
        let pipe = data.as_pipe_params_mut();
        pipe.user_defined = PipeUserDefinedData::from(payload);
        pipe.flags = PipeFlags::new().with_gpa_direct(true);
    }
    assert_eq!(
        <[u8; 112]>::from(data.as_pipe_params().user_defined),
        payload
    );
    assert_eq!(data.as_pipe_params().flags.into_bits(), 1);
    assert_eq!(
        (&data[4..116], &data[116..]),
        (&payload[..], &1u32.to_le_bytes()[..])
    );
    data[4] = 0xfe;
    assert_eq!(
        <[u8; 112]>::from(data.as_pipe_params().user_defined)[0],
        0xfe
    );
    let raw: [u8; 120] = data.into();
    assert_eq!(&UserDefinedData::from(raw)[..], &raw);
    assert_eq!(<[u8; 112]>::from(PipeUserDefinedData::default()), [0; 112]);
    let diag = format!("{:?}", UserDefinedData::from([0xab; 120]));
    assert_eq!(diag, format!("UserDefinedData([{}])", "AB".repeat(120)));
}

// Test: Populate unaligned hvsocket offer fields inside user-defined data.
// Expected: Flags, version, and silo GUID round-trip at protocol offsets
//       without overwriting bytes past HvsockUserDefinedParameters.
#[test]
fn hvsock_offer_views_preserve_unaligned_fields_and_tail() {
    let silo = guid::guid!("01234567-89ab-cdef-0123-456789abcdef");
    for accept in [false, true] {
        for container in [false, true] {
            let mut data = UserDefinedData::from([0xa5; 120]);
            *data.as_hvsock_params_mut() =
                HvsockUserDefinedParameters::new(accept, container, silo);
            let parsed = data.as_hvsock_params();
            assert_eq!(parsed.pipe_type, PipeType::BYTE);
            assert_eq!(parsed.is_for_guest_accept, u8::from(accept));
            assert_eq!(parsed.is_for_guest_container, u8::from(container));
            assert_eq!(parsed.version.get(), HvsockParametersVersion::RS5);
            assert_eq!(parsed.silo_id.get(), silo);
            assert_eq!(&data[6..10], &1u32.to_le_bytes());
            assert!(
                data[size_of::<HvsockUserDefinedParameters>()..]
                    .iter()
                    .all(|b| *b == 0xa5)
            );
        }
    }
}

// Test: Convert hvsocket connect requests between wire and public structs.
// Expected: Endpoint, service, silo, and hosted_silo_unaware round-trip
//       cleanly and default upgrades zero-initialize silo_id.
#[test]
fn hvsock_connect_request_conversions_preserve_identities() {
    let base = TlConnectRequest {
        endpoint_id: guid::guid!("11111111-2222-3333-4444-555555555555"),
        service_id: guid::guid!("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
    };
    let mut wire = TlConnectRequest2::from(base);
    assert_eq!(wire.silo_id, Guid::ZERO);
    wire.silo_id = guid::guid!("12345678-1234-5678-90ab-cdef12345678");
    for unaware in [false, true] {
        let req = HvsockConnectRequest::from_message(wire, unaware);
        assert_eq!(
            (req.endpoint_id, req.service_id),
            (base.endpoint_id, base.service_id)
        );
        assert_eq!(
            (req.silo_id, req.hosted_silo_unaware),
            (wire.silo_id, unaware)
        );
        assert_eq!(TlConnectRequest2::from(req).as_bytes(), wire.as_bytes());
        for success in [false, true] {
            let res = HvsockConnectResult::from_request(&req, success);
            assert_eq!(
                (res.endpoint_id, res.service_id, res.success),
                (base.endpoint_id, base.service_id, success)
            );
        }
    }
}

// Test: Translate TlConnectResult protocol statuses into HvsockConnectResult.
// Expected: Only STATUS_SUCCESS maps to success=true while identities survive.
#[test]
fn hvsock_connect_result_maps_only_status_success() {
    let endpoint_id = guid::guid!("11111111-2222-3333-4444-555555555555");
    let service_id = guid::guid!("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    for status in [
        STATUS_SUCCESS,
        STATUS_CONNECTION_REFUSED,
        STATUS_UNSUCCESSFUL,
        1,
    ] {
        let result = HvsockConnectResult::from(TlConnectResult {
            endpoint_id,
            service_id,
            status,
        });
        assert_eq!(result.endpoint_id, endpoint_id);
        assert_eq!(result.service_id, service_id);
        assert_eq!(result.success, status == STATUS_SUCCESS);
    }
}

// Test: Encode a GPADL filling both header and full-size continuation body.
// Expected: Parsing under V1 and Copper preserves IDs, counts, and every PFN.
#[test]
fn multipart_gpadl_messages_preserve_full_page_lists() {
    let (header, body, ranges) = build_full_gpadl_messages();
    assert!(header.data().len() <= MAX_MESSAGE_SIZE);
    assert_eq!(body.data().len(), MAX_MESSAGE_SIZE);
    for negotiated in [Version::V1, Version::Copper] {
        let connected = version(negotiated, FeatureFlags::new());
        let mut received = Vec::new();
        let Message::GpadlHeader(h, data) = Message::parse(header.data(), connected).unwrap()
        else {
            panic!("expected GPADL header");
        };
        assert_eq!(
            (h.channel_id, h.gpadl_id, usize::from(h.len), h.count),
            (ChannelId(37), GpadlId(0x8765_4321), ranges.len(), 1)
        );
        received.extend_from_slice(data);
        let Message::GpadlBody(b, data) = Message::parse(body.data(), connected).unwrap() else {
            panic!("expected GPADL body");
        };
        assert_eq!((b.gpadl_id, b.rsvd), (GpadlId(0x8765_4321), 0));
        received.extend_from_slice(data);
        assert_eq!(received, ranges);
    }
}

// Test: Serialize ModifyConnection with trailing bytes to wire format.
// Expected: Message type, both 64-bit GPAs, and trailing bytes match wire.
#[test]
fn modify_connection_wire_encoding_matches_protocol() {
    let modify = OutgoingMessage::with_data(
        &ModifyConnection {
            parent_to_child_monitor_page_gpa: 0x1234_5678_9abc_d000,
            child_to_parent_monitor_page_gpa: 0xfedc_ba98_7654_3000,
        },
        &[0xde, 0xad],
    );
    assert_eq!(
        modify.data(),
        &[
            25, 0, 0, 0, 0, 0, 0, 0, 0, 0xd0, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12, 0, 0x30, 0x54,
            0x76, 0x98, 0xba, 0xdc, 0xfe, 0xde, 0xad,
        ]
    );
}

// Test: Parse monitor-page and pause/resume control packets across versions.
// Expected: Copper plus each packet's own capability bit are required; valid
//       packets preserve payloads and tails while short bodies fail.
#[test]
fn connection_control_packets_require_copper_and_capability() {
    let modify = FeatureFlags::new().with_modify_connection(true);
    let pause = FeatureFlags::new().with_pause_resume(true);
    let flag_cases = [
        (FeatureFlags::new(), false, false),
        (modify, true, false),
        (pause, false, true),
        (modify | pause, true, true),
    ];
    for (packet, kind, needs_pause) in control_packets() {
        for ver in [None, Some(Version::Iron), Some(Version::Copper)] {
            for (flags, has_mod, has_pause) in flag_cases {
                let conn = ver.and_then(|v| version(v, flags));
                let ok =
                    ver == Some(Version::Copper) && if needs_pause { has_pause } else { has_mod };
                if ok {
                    assert_control_packet_parsed(&packet, kind, needs_pause, conn);
                } else {
                    assert!(matches!(
                        Message::parse(packet.data(), conn),
                        Err(ParseError::InvalidMessageType(actual)) if actual == kind
                    ));
                }
            }
        }
    }
}

// Test: Verify TlConnectRequest/2 wire bytes, truncation, and version gating.
// Expected: Wire bytes match protocol layout; disconnected and Win8.1 sessions
//       reject TL_CONNECT_REQUEST, and bodies under 40 bytes fail.
#[test]
fn socket_request_wire_encoding_and_version_gating() {
    let request = tl_connect_request();
    assert_eq!(OutgoingMessage::new(&request).data(), &TL_CONNECT_WIRE);
    assert_eq!(
        OutgoingMessage::new(&request.base).data(),
        &TL_CONNECT_WIRE[..40]
    );
    let ty = MessageType::TL_CONNECT_REQUEST;
    for connected in [None, version(Version::Win8_1, FeatureFlags::new())] {
        assert!(matches!(
            Message::parse(&TL_CONNECT_WIRE, connected),
            Err(ParseError::InvalidMessageType(actual)) if actual == ty
        ));
    }
    for ver in [Version::Win10, Version::Win10Rs5, Version::Copper] {
        let conn = version(ver, FeatureFlags::new());
        for len in 8..40 {
            assert!(matches!(
                Message::parse(&TL_CONNECT_WIRE[..len], conn),
                Err(ParseError::MessageTooSmall(Some(actual))) if actual == ty
            ));
        }
    }
}

// Test: Decode legacy and silo-aware socket requests across packet lengths.
// Expected: RS5/Copper pick TlConnectRequest2 only when complete, while Win10
//       or shorter packets preserve identities and every unconsumed tail byte.
#[test]
fn socket_request_size_fallback_preserves_identities_and_tails() {
    let mut extended = TL_CONNECT_WIRE.to_vec();
    extended.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    for ver in [Version::Win10, Version::Win10Rs5, Version::Copper] {
        let conn = version(ver, FeatureFlags::new());
        for len in 40..=extended.len() {
            match Message::parse(&extended[..len], conn).unwrap() {
                Message::TlConnectRequest(v, tail) => {
                    assert!(ver == Version::Win10 || len < 56);
                    assert_eq!((v.endpoint_id, v.service_id), (TL_ENDPOINT, TL_SERVICE));
                    assert_eq!(tail, &extended[40..len]);
                }
                Message::TlConnectRequest2(v, tail) => {
                    assert!(ver != Version::Win10 && len >= 56);
                    assert_eq!(v.base.endpoint_id, TL_ENDPOINT);
                    assert_eq!((v.base.service_id, v.silo_id), (TL_SERVICE, TL_SILO));
                    assert_eq!(tail, &extended[56..len]);
                }
                other => panic!("unexpected socket request: {other:?}"),
            }
        }
    }
}
