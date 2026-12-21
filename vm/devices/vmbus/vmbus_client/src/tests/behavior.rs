// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral tests for VMBus client negotiation, restore, GPADLs, and hvsock.

use super::*;
use test_with_tracing::test;

struct PostPermits {
    recv: mesh::Receiver<()>,
    blocked: mesh::Sender<()>,
}

struct PermittedServerClient {
    sender: mesh::Sender<OutgoingMessage>,
    permits: PostPermits,
}

impl PollPostMessage for PermittedServerClient {
    fn poll_post_message(
        &mut self,
        cx: &mut Context<'_>,
        connection_id: u32,
        typ: u32,
        msg: &[u8],
    ) -> Poll<()> {
        assert_eq!(
            connection_id,
            protocol::VMBUS_MESSAGE_REDIRECT_CONNECTION_ID
        );
        assert_eq!(typ, 1);
        match self.permits.recv.poll_recv(cx) {
            Poll::Ready(result) => result.unwrap(),
            Poll::Pending => {
                self.permits.blocked.send(());
                return Poll::Pending;
            }
        }
        self.sender
            .send(OutgoingMessage::from_message(msg).unwrap());
        Poll::Ready(())
    }
}

fn test_init_with_permits(
    driver: &DefaultDriver,
    permits: PostPermits,
) -> (TestServer, VmbusClient) {
    let (msg_send, msg_recv) = mesh::channel();
    let (synic_send, synic_recv) = mesh::channel();
    let server = TestServer {
        messages: synic_recv,
        send: msg_send,
    };
    let mut client = VmbusClientBuilder::new(
        NoopSynicEvents,
        TestMessageSource {
            msg_recv,
            paused: false,
        },
        PermittedServerClient {
            sender: synic_send,
            permits,
        },
    )
    .build(driver);
    client.start();
    (server, client)
}

fn saved_channel(id: u32, state: saved_state::ChannelState) -> saved_state::Channel {
    saved_state::Channel {
        id,
        state,
        offer: protocol::OfferChannel {
            channel_id: ChannelId(id),
            interface_id: Guid::new_random(),
            instance_id: Guid::new_random(),
            ..FromZeros::new_zeroed()
        }
        .into(),
    }
}

fn snapshot(channels: Vec<saved_state::Channel>, gpadls: Vec<saved_state::Gpadl>) -> SavedState {
    SavedState {
        client_state: saved_state::ClientState::Connected {
            version: Version::Copper as u32,
            feature_flags: SUPPORTED_FEATURE_FLAGS.into(),
        },
        channels,
        gpadls,
        pending_messages: Vec::new(),
    }
}

fn malformed_snapshot(case: usize) -> SavedState {
    let mut saved = snapshot(Vec::new(), Vec::new());
    match case {
        0 => {
            saved.client_state = saved_state::ClientState::Connected {
                version: 0xdead,
                feature_flags: 0,
            }
        }
        1 => {
            saved.client_state = saved_state::ClientState::Connected {
                version: Version::Copper as u32,
                feature_flags: u32::MAX,
            }
        }
        2 => saved.gpadls.push(saved_state::Gpadl {
            gpadl_id: 1,
            channel_id: 99,
            state: saved_state::GpadlState::Created,
        }),
        3 => {
            saved
                .channels
                .push(saved_channel(7, saved_state::ChannelState::Offered));
            saved.gpadls = vec![
                saved_state::Gpadl {
                    gpadl_id: 1,
                    channel_id: 7,
                    state: saved_state::GpadlState::Created,
                };
                2
            ];
        }
        4 => saved.pending_messages.push(saved_state::PendingMessage {
            data: vec![0; protocol::MAX_MESSAGE_SIZE + 1],
        }),
        _ => unreachable!(),
    }
    saved
}

fn unclaimed_channel_snapshot() -> SavedState {
    let mut saved = snapshot(
        vec![saved_channel(7, saved_state::ChannelState::Opened)],
        vec![
            saved_state::Gpadl {
                gpadl_id: 11,
                channel_id: 7,
                state: saved_state::GpadlState::Created,
            },
            saved_state::Gpadl {
                gpadl_id: 12,
                channel_id: 7,
                state: saved_state::GpadlState::TearingDown,
            },
        ],
    );
    saved.pending_messages.push(saved_state::PendingMessage {
        data: OutgoingMessage::new(&protocol::GpadlTeardown {
            channel_id: ChannelId(7),
            gpadl_id: GpadlId(12),
        })
        .data()
        .to_vec(),
    });
    saved
}

async fn connect_without_features(
    server: &mut TestServer,
    client: &mut VmbusClient,
) -> ConnectResult {
    let peer = async {
        let contact = server.next().await.unwrap();
        assert!(matches!(
            Message::parse(contact.data(), None).unwrap(),
            Message::InitiateContact2(..)
        ));
        server.send(in_msg(
            MessageType::VERSION_RESPONSE,
            protocol::VersionResponse2 {
                version_response: protocol::VersionResponse {
                    version_supported: 1,
                    connection_state: ConnectionState::SUCCESSFUL,
                    ..FromZeros::new_zeroed()
                },
                supported_features: 0,
            },
        ));
        check_message(server.next().await.unwrap(), protocol::RequestOffers {});
        server.send(in_msg(
            MessageType::OFFER_CHANNEL,
            protocol::OfferChannel {
                channel_id: ChannelId(7),
                interface_id: Guid::new_random(),
                instance_id: Guid::new_random(),
                ..FromZeros::new_zeroed()
            },
        ));
        server.send(in_msg(MessageType::ALL_OFFERS_DELIVERED, [0]));
    };
    (client.connect(0, None, Guid::ZERO), peer)
        .join()
        .await
        .0
        .unwrap()
}

fn legacy_open() -> OpenRequest {
    OpenRequest {
        open_data: OpenData {
            ring_gpadl_id: GpadlId(17),
            ring_offset: 2,
            target_vp: Some(3),
            event_flag: 7,
            connection_id: 19,
            user_data: UserDefinedData::default(),
        },
        incoming_event: None,
        use_vtl2_connection_id: false,
    }
}

async fn check_legacy_option_rejections(offer: &OfferInfo) {
    let mut bad_flag = legacy_open();
    bad_flag.open_data.event_flag = 8;
    let err = offer
        .request_send
        .call_failable(ChannelRequest::Open, bad_flag)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("event flag"));

    let mut vtl2_conn = legacy_open();
    vtl2_conn.use_vtl2_connection_id = true;
    assert!(
        offer
            .request_send
            .call_failable(ChannelRequest::Open, vtl2_conn)
            .await
            .is_err()
    );

    let mut with_event = legacy_open();
    with_event.incoming_event = Some(Event::new());
    assert!(
        offer
            .request_send
            .call_failable(ChannelRequest::Open, with_event)
            .await
            .is_err()
    );
}

async fn check_restore_claim_rejections(first: &OfferInfo, second: &OfferInfo) {
    let bad_cases = [
        (Some(Event::new()), None, "both be set or unset"),
        (None, Some(1), "both be set or unset"),
        (Some(Event::new()), Some(0), "invalid event flag"),
        (Some(Event::new()), Some(2048), "invalid event flag"),
    ];
    for (incoming_event, redirected_event_flag, expected) in bad_cases {
        let req = RestoreRequest {
            incoming_event,
            redirected_event_flag,
            connection_id: 5,
        };
        let err = first
            .request_send
            .call_failable(ChannelRequest::Restore, req)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains(expected), "{err:#}");
    }
    let claim = || RestoreRequest {
        incoming_event: Some(Event::new()),
        redirected_event_flag: Some(1),
        connection_id: 5,
    };
    let ok = first
        .request_send
        .call_failable(ChannelRequest::Restore, claim())
        .await
        .unwrap();
    assert_eq!(ok.redirected_event_flag, Some(1));
    let dup_flag = second
        .request_send
        .call_failable(ChannelRequest::Restore, claim())
        .await
        .unwrap_err();
    assert!(format!("{dup_flag:#}").contains("already in use"));
    let dup_claim = first
        .request_send
        .call_failable(ChannelRequest::Restore, claim())
        .await
        .unwrap_err();
    assert!(format!("{dup_claim:#}").contains("invalid channel state"));
}

async fn check_large_gpadl_fragments(server: &mut TestServer, offer: &OfferInfo) {
    let mut buf = vec![100 * vmbus_ring::PAGE_SIZE as u64];
    buf.extend(1..=100);
    let create = offer.request_send.call_failable(
        ChannelRequest::Gpadl,
        GpadlRequest {
            id: GpadlId(17),
            count: 1,
            buf: buf.clone(),
        },
    );
    let hdr_vals = protocol::GpadlHeader::MAX_DATA_VALUES;
    check_message_with_data(
        server.next().await.unwrap(),
        protocol::GpadlHeader {
            channel_id: ChannelId(0),
            gpadl_id: GpadlId(17),
            len: (buf.len() * 8) as u16,
            count: 1,
        },
        buf[..hdr_vals].as_bytes(),
    );
    for chunk in buf[hdr_vals..].chunks(protocol::GpadlBody::MAX_DATA_VALUES) {
        check_message_with_data(
            server.next().await.unwrap(),
            protocol::GpadlBody {
                rsvd: 0,
                gpadl_id: GpadlId(17),
            },
            chunk.as_bytes(),
        );
    }
    server.send(in_msg(
        MessageType::GPADL_CREATED,
        protocol::GpadlCreated {
            channel_id: ChannelId(0),
            gpadl_id: GpadlId(17),
            status: 0,
        },
    ));
    create.await.unwrap();
}

async fn verify_hvsock_peer_isolation(
    server: &mut TestServer,
    connection: &mut ConnectResult,
    client: &VmbusClient,
) {
    let first_req = HvsockConnectRequest {
        service_id: guid::guid!("11111111-2222-3333-4444-555555555555"),
        endpoint_id: guid::guid!("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        silo_id: guid::guid!("01234567-89ab-cdef-0123-456789abcdef"),
        hosted_silo_unaware: false,
    };
    let second_req = HvsockConnectRequest {
        endpoint_id: guid::guid!("99999999-8888-7777-6666-555555555555"),
        ..first_req
    };
    let mut first = Box::pin(client.access().connect_hvsock(first_req));
    let second = client.access().connect_hvsock(second_req);
    for req in [first_req, second_req] {
        check_message(
            server.next().await.unwrap(),
            protocol::TlConnectRequest2 {
                base: protocol::TlConnectRequest {
                    service_id: req.service_id,
                    endpoint_id: req.endpoint_id,
                },
                silo_id: req.silo_id,
            },
        );
    }
    for (endpoint_id, status) in [
        (Guid::ZERO, protocol::STATUS_CONNECTION_REFUSED),
        (first_req.endpoint_id, protocol::STATUS_SUCCESS),
        (second_req.endpoint_id, protocol::STATUS_CONNECTION_REFUSED),
    ] {
        server.send(in_msg(
            MessageType::TL_CONNECT_REQUEST_RESULT,
            protocol::TlConnectResult {
                service_id: first_req.service_id,
                endpoint_id,
                status,
            },
        ));
    }
    assert!(second.await.is_none());
    assert!(first.as_mut().now_or_never().is_none());
    let ordinary = protocol::OfferChannel {
        channel_id: ChannelId(7),
        interface_id: first_req.service_id,
        instance_id: first_req.endpoint_id,
        ..FromZeros::new_zeroed()
    };
    server.send(in_msg(MessageType::OFFER_CHANNEL, ordinary));
    assert_eq!(connection.offer_recv.next().await.unwrap().offer, ordinary);
    assert!(first.as_mut().now_or_never().is_none());
    let mut user_defined = UserDefinedData::from([0x5a; 120]);
    *user_defined.as_hvsock_params_mut() =
        protocol::HvsockUserDefinedParameters::new(false, true, first_req.silo_id);
    let socket = protocol::OfferChannel {
        channel_id: ChannelId(8),
        flags: OfferFlags::new()
            .with_named_pipe_mode(true)
            .with_tlnpi_provider(true),
        user_defined,
        connection_id: 0x1234,
        ..ordinary
    };
    server.send(in_msg(MessageType::OFFER_CHANNEL, socket));
    let offer = first.await.unwrap();
    assert_eq!(offer.offer, socket);
    assert!(connection.offer_recv.next().now_or_never().is_none());
    server.send(in_msg(
        MessageType::RESCIND_CHANNEL_OFFER,
        protocol::RescindChannelOffer {
            channel_id: ChannelId(8),
        },
    ));
    offer.revoke_recv.await.unwrap();
    drop(offer.request_send);
    check_message(
        server.next().await.unwrap(),
        protocol::RelIdReleased {
            channel_id: ChannelId(8),
        },
    );
}

async fn run_backpressure_offer_test(driver: &DefaultDriver) {
    let (permit_send, permit_recv) = mesh::channel();
    let (blocked_send, mut blocked_recv) = mesh::channel();
    let (mut server, mut client) = test_init_with_permits(
        driver,
        PostPermits {
            recv: permit_recv,
            blocked: blocked_send,
        },
    );
    for _ in 0..2 {
        permit_send.send(());
    }
    let mut connection = server.get_channels(&mut client, 1).await;
    let channel = &connection.offers[0];
    let mut open = Box::pin(
        channel
            .request_send
            .call_failable(ChannelRequest::Open, legacy_open()),
    );
    blocked_recv.next().await.unwrap();
    let offer = protocol::OfferChannel {
        channel_id: ChannelId(9),
        interface_id: guid::guid!("11111111-2222-3333-4444-555555555555"),
        instance_id: guid::guid!("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        user_defined: UserDefinedData::from([0x39; 120]),
        ..FromZeros::new_zeroed()
    };
    server.send(in_msg(MessageType::OFFER_CHANNEL, offer));
    assert_eq!(connection.offer_recv.next().await.unwrap().offer, offer);
    assert!(open.as_mut().now_or_never().is_none());
    assert!(server.next().now_or_never().is_none());
    permit_send.send(());
    check_message(
        server.next().await.unwrap(),
        protocol::OpenChannel2 {
            open_channel: protocol::OpenChannel {
                channel_id: ChannelId(0),
                open_id: 0,
                ring_buffer_gpadl_id: GpadlId(17),
                target_vp: 3,
                downstream_ring_buffer_page_offset: 2,
                user_data: UserDefinedData::default(),
            },
            connection_id: 19,
            event_flag: 7,
            flags: OpenChannelFlags::new(),
        },
    );
    server.send(in_msg(
        MessageType::OPEN_CHANNEL_RESULT,
        protocol::OpenResult {
            channel_id: ChannelId(0),
            open_id: 0,
            status: 0,
        },
    ));
    assert_eq!(open.await.unwrap().redirected_event_flag, None);
    permit_send.send(());
    channel
        .request_send
        .call(ChannelRequest::Close, ())
        .await
        .unwrap();
    check_message(
        server.next().await.unwrap(),
        protocol::CloseChannel {
            channel_id: ChannelId(0),
        },
    );
    permit_send.send(());
    server.stop_client(&mut client).await;
}

async fn unload_with_host(server: &mut TestServer, client: VmbusClient) {
    let host = async {
        check_message(server.next().await.unwrap(), protocol::Unload {});
        server.send(in_msg(
            MessageType::UNLOAD_COMPLETE,
            protocol::UnloadComplete {},
        ));
    };
    (client.unload(), host).join().await;
}

async fn drain_post_restore_gpadls(server: &mut TestServer) {
    check_message(
        server.next().await.unwrap(),
        protocol::GpadlTeardown {
            channel_id: ChannelId(7),
            gpadl_id: GpadlId(12),
        },
    );
    check_message(
        server.next().await.unwrap(),
        protocol::CloseChannel {
            channel_id: ChannelId(7),
        },
    );
    check_message(
        server.next().await.unwrap(),
        protocol::GpadlTeardown {
            channel_id: ChannelId(7),
            gpadl_id: GpadlId(11),
        },
    );
    for id in [11, 12] {
        server.send(in_msg(
            MessageType::GPADL_TORNDOWN,
            protocol::GpadlTorndown {
                gpadl_id: GpadlId(id),
            },
        ));
    }
}

// Test: Modify through the public access handle, then unload the connection.
// Expected: Zero GPAs serialize, status survives, and unload awaits reply.
#[async_test]
async fn public_modify_and_unload_use_the_negotiated_connection(driver: DefaultDriver) {
    let (mut server, mut client) = test_init(&driver);
    server.connect(&mut client).await;
    let modify = client.access().modify(ModifyConnectionRequest::default());
    let host = async {
        check_message(
            server.next().await.unwrap(),
            protocol::ModifyConnection {
                child_to_parent_monitor_page_gpa: 0,
                parent_to_child_monitor_page_gpa: 0,
            },
        );
        server.send(in_msg(
            MessageType::MODIFY_CONNECTION_RESPONSE,
            protocol::ModifyConnectionResponse {
                connection_state: ConnectionState::FAILED_LOW_RESOURCES,
            },
        ));
    };
    assert_eq!(
        (modify, host).join().await.0,
        ConnectionState::FAILED_LOW_RESOURCES
    );
    unload_with_host(&mut server, client).await;
}

// Test: Restore malformed snapshots with bad version, flags, GPADLs, messages.
// Expected: Each invalid snapshot returns its typed RestoreError variant.
#[async_test]
async fn restore_rejects_malformed_snapshot_inputs(driver: DefaultDriver) {
    for case in 0..5 {
        let (_server, mut client) = test_init(&driver);
        client.stop().await;
        let error = client.restore(malformed_snapshot(case)).await.unwrap_err();
        match (case, error) {
            (0, RestoreError::UnsupportedVersion(0xdead))
            | (1, RestoreError::UnsupportedFeatureFlags(u32::MAX))
            | (2, RestoreError::GpadlForUnknownChannelId(99))
            | (3, RestoreError::DuplicateGpadlId(1))
            | (4, RestoreError::InvalidPendingMessage(_)) => {}
            (_, error) => panic!("unexpected restore failure: {error}"),
        }
    }
}

// Test: Leave a restored opened channel unclaimed with active GPADLs.
// Expected: Post-restore replays teardown, closes channel, and drains GPADLs.
#[async_test]
async fn post_restore_closes_unclaimed_channels_and_drains_saved_gpadls(driver: DefaultDriver) {
    let (mut server, mut client) = test_init(&driver);
    client.stop().await;
    let connection = client
        .restore(unclaimed_channel_snapshot())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(connection.offers.len(), 1);
    client.post_restore().await;
    client.start();
    drain_post_restore_gpadls(&mut server).await;
    server.stop_client(&mut client).await;
    let saved = client.save().await;
    assert!(saved.gpadls.is_empty() && saved.channels.len() == 1);
    assert_eq!(saved.channels[0].state, saved_state::ChannelState::Offered);
}

// Test: Claim restored channels with invalid, conflicting, and valid flags.
// Expected: Invalid requests fail without consuming channel; valid claims work.
#[async_test]
async fn restored_channel_claims_validate_event_flags_and_allow_retry(driver: DefaultDriver) {
    let (mut server, mut client) = test_init(&driver);
    client.stop().await;
    let connection = client
        .restore(snapshot(
            vec![
                saved_channel(7, saved_state::ChannelState::Opened),
                saved_channel(8, saved_state::ChannelState::Opened),
            ],
            Vec::new(),
        ))
        .await
        .unwrap()
        .unwrap();
    client.start();
    check_restore_claim_rejections(&connection.offers[0], &connection.offers[1]).await;
    let req = RestoreRequest {
        incoming_event: None,
        redirected_event_flag: None,
        connection_id: 6,
    };
    let res = connection.offers[1]
        .request_send
        .call_failable(ChannelRequest::Restore, req)
        .await
        .unwrap();
    assert_eq!(res.redirected_event_flag, None);
    server.stop_client(&mut client).await;
    client.post_restore().await;
}

// Test: Request a connection modification while another is still pending.
// Expected: Duplicate fails locally; first receives host reply with no extra.
#[async_test]
async fn concurrent_connection_modification_rejects_only_the_duplicate(driver: DefaultDriver) {
    let (mut server, mut client) = test_init(&driver);
    server.connect(&mut client).await;
    let access = client.access();
    let mut first = pin!(access.modify(ModifyConnectionRequest::default()));
    assert!(first.as_mut().now_or_never().is_none());
    check_message(
        server.next().await.unwrap(),
        protocol::ModifyConnection {
            child_to_parent_monitor_page_gpa: 0,
            parent_to_child_monitor_page_gpa: 0,
        },
    );
    assert_eq!(
        access.modify(ModifyConnectionRequest::default()).await,
        ConnectionState::FAILED_UNKNOWN_FAILURE,
    );
    server.send(in_msg(
        MessageType::MODIFY_CONNECTION_RESPONSE,
        protocol::ModifyConnectionResponse {
            connection_state: ConnectionState::SUCCESSFUL,
        },
    ));
    assert_eq!(first.await, ConnectionState::SUCCESSFUL);
    assert!(server.next().now_or_never().is_none());
}

// Test: Reject a supported connection, then retry against a healthy host.
// Expected: Exact failure status is returned and retry succeeds on Copper.
#[async_test]
async fn rejected_connection_preserves_host_status_and_allows_retry(driver: DefaultDriver) {
    let (mut server, mut client) = test_init(&driver);
    let peer = async {
        let contact = server.next().await.unwrap();
        assert!(matches!(
            Message::parse(contact.data(), None).unwrap(),
            Message::InitiateContact2(..)
        ));
        server.send(in_msg(
            MessageType::VERSION_RESPONSE,
            protocol::VersionResponse2 {
                version_response: protocol::VersionResponse {
                    version_supported: 1,
                    connection_state: ConnectionState::FAILED_LOW_RESOURCES,
                    ..FromZeros::new_zeroed()
                },
                supported_features: 0,
            },
        ));
    };
    let (result, ()) = (client.connect(0, None, Guid::ZERO), peer).join().await;
    assert!(matches!(
        result,
        Err(ConnectError::FailedToConnect(
            ConnectionState::FAILED_LOW_RESOURCES
        ))
    ));
    let connection = server.connect(&mut client).await;
    assert_eq!(connection.version.version, Version::Copper);
}

// Test: Reject both supported protocol versions during negotiation.
// Expected: Fallback Copper->Iron terminates with NoSupportedVersions.
#[async_test]
async fn unsupported_host_versions_terminate_negotiation(driver: DefaultDriver) {
    let (mut server, mut client) = test_init(&driver);
    let peer = async {
        for expected in [Version::Copper, Version::Iron] {
            let contact = server.next().await.unwrap();
            let version = match Message::parse(contact.data(), None).unwrap() {
                Message::InitiateContact2(msg, _) => msg.initiate_contact.version_requested,
                Message::InitiateContact(msg, _) => msg.version_requested,
                other => panic!("expected contact, got {other:?}"),
            };
            assert_eq!(version, expected as u32);
            server.send(in_msg(
                MessageType::VERSION_RESPONSE,
                protocol::VersionResponse {
                    version_supported: 0,
                    connection_state: ConnectionState::SUCCESSFUL,
                    ..FromZeros::new_zeroed()
                },
            ));
        }
    };
    let (result, ()) = (client.connect(0, None, Guid::ZERO), peer).join().await;
    assert!(matches!(result, Err(ConnectError::NoSupportedVersions)));
}

async fn verify_legacy_open_and_close(server: &mut TestServer, offer: &OfferInfo) {
    let open = offer
        .request_send
        .call_failable(ChannelRequest::Open, legacy_open());
    check_message(
        server.next().await.unwrap(),
        protocol::OpenChannel {
            channel_id: ChannelId(7),
            open_id: 0,
            ring_buffer_gpadl_id: GpadlId(17),
            target_vp: 3,
            downstream_ring_buffer_page_offset: 2,
            user_data: UserDefinedData::default(),
        },
    );
    server.send(in_msg(
        MessageType::OPEN_CHANNEL_RESULT,
        protocol::OpenResult {
            channel_id: ChannelId(7),
            open_id: 0,
            status: 0,
        },
    ));
    assert_eq!(open.await.unwrap().redirected_event_flag, None);
    let dup = offer
        .request_send
        .call_failable(ChannelRequest::Open, legacy_open())
        .await;
    assert!(format!("{:#}", dup.unwrap_err()).contains("invalid channel state"));
    let req = RestoreRequest {
        incoming_event: None,
        redirected_event_flag: None,
        connection_id: 19,
    };
    let bad = offer
        .request_send
        .call_failable(ChannelRequest::Restore, req)
        .await;
    assert!(format!("{:#}", bad.unwrap_err()).contains("invalid channel state"));
    offer
        .request_send
        .call(ChannelRequest::Close, ())
        .await
        .unwrap();
    check_message(
        server.next().await.unwrap(),
        protocol::CloseChannel {
            channel_id: ChannelId(7),
        },
    );
    offer
        .request_send
        .call(ChannelRequest::Close, ())
        .await
        .unwrap();
}

async fn check_coalesced_teardown(server: &mut TestServer, offer: &OfferInfo) {
    let first = offer
        .request_send
        .call(ChannelRequest::TeardownGpadl, GpadlId(17));
    check_message(
        server.next().await.unwrap(),
        protocol::GpadlTeardown {
            channel_id: ChannelId(0),
            gpadl_id: GpadlId(17),
        },
    );
    let second = offer
        .request_send
        .call(ChannelRequest::TeardownGpadl, GpadlId(17));
    // A close RPC on the same stream is a barrier for the second teardown.
    offer
        .request_send
        .call(ChannelRequest::Close, ())
        .await
        .unwrap();
    assert!(server.next().now_or_never().is_none());
    server.send(in_msg(
        MessageType::GPADL_TORNDOWN,
        protocol::GpadlTorndown {
            gpadl_id: GpadlId(17),
        },
    ));
    first.await.unwrap();
    second.await.unwrap();
}

async fn start_single_page_gpadl(
    server: &mut TestServer,
    offer: &OfferInfo,
    channel_id: u32,
    gpadl_id: u32,
) -> mesh::rpc::PendingFailableRpc<()> {
    let req = GpadlRequest {
        id: GpadlId(gpadl_id),
        count: 1,
        buf: vec![vmbus_ring::PAGE_SIZE as u64, 42],
    };
    let buf = req.buf.clone();
    let rpc = offer.request_send.call_failable(ChannelRequest::Gpadl, req);
    check_message_with_data(
        server.next().await.unwrap(),
        protocol::GpadlHeader {
            channel_id: ChannelId(channel_id),
            gpadl_id: GpadlId(gpadl_id),
            len: 16,
            count: 1,
        },
        buf.as_bytes(),
    );
    rpc
}

// Test: Open a channel on a host with no optional connection/event features.
// Expected: Unsupported options fail locally; legacy retry opens and closes.
#[async_test]
async fn legacy_host_rejects_unsupported_options_and_accepts_compatible_retry(
    driver: DefaultDriver,
) {
    let (mut server, mut client) = test_init(&driver);
    let connection = connect_without_features(&mut server, &mut client).await;
    let offer = &connection.offers[0];
    let mod_res = client
        .access()
        .modify(ModifyConnectionRequest::default())
        .await;
    assert_eq!(mod_res, ConnectionState::FAILED_UNKNOWN_FAILURE);
    check_legacy_option_rejections(offer).await;
    verify_legacy_open_and_close(&mut server, offer).await;
    client.stop().await;
    assert!(server.next().now_or_never().is_none());
}

// Test: Send a multi-message GPADL and request teardown twice before reply.
// Expected: Fragments preserve GPAs; both waiters finish on one host reply.
#[async_test]
async fn large_gpadl_preserves_fragments_and_coalesces_teardown_waiters(driver: DefaultDriver) {
    let (mut server, mut client) = test_init(&driver);
    let connection = server.get_channels(&mut client, 1).await;
    let offer = &connection.offers[0];
    assert!(
        offer
            .request_send
            .call(ChannelRequest::TeardownGpadl, GpadlId(999))
            .await
            .is_err()
    );
    check_large_gpadl_fragments(&mut server, offer).await;
    check_coalesced_teardown(&mut server, offer).await;
}

// Test: Create GPADLs on two channels and return host results in reverse.
// Expected: Failure ends only its caller; the other waits for its success.
#[async_test]
async fn concurrent_gpadl_results_remain_bound_to_their_channel_and_handle(driver: DefaultDriver) {
    let (mut server, mut client) = test_init(&driver);
    let connection = server.get_channels(&mut client, 2).await;
    let mut first = pin!(start_single_page_gpadl(&mut server, &connection.offers[0], 0, 17).await);
    let second = start_single_page_gpadl(&mut server, &connection.offers[1], 1, 18).await;
    server.send(in_msg(
        MessageType::GPADL_CREATED,
        protocol::GpadlCreated {
            channel_id: ChannelId(1),
            gpadl_id: GpadlId(18),
            status: protocol::STATUS_UNSUCCESSFUL,
        },
    ));
    assert!(second.await.is_err());
    assert!(first.as_mut().now_or_never().is_none());
    server.send(in_msg(
        MessageType::GPADL_CREATED,
        protocol::GpadlCreated {
            channel_id: ChannelId(0),
            gpadl_id: GpadlId(17),
            status: 0,
        },
    ));
    first.await.unwrap();
}

// Test: Resolve simultaneous hvsock requests sharing a service in reverse.
// Expected: Stray replies drop; failure/offer route to matching endpoints.
#[async_test]
async fn public_hvsock_results_preserve_peer_requests_and_offer_payloads(driver: DefaultDriver) {
    let (mut server, mut client) = test_init(&driver);
    let mut connection = server.connect(&mut client).await;
    verify_hvsock_peer_isolation(&mut server, &mut connection, &client).await;
}

// Test: Block an outgoing open using host-controlled message-post permits.
// Expected: Incoming offers still arrive; releasing permit completes open.
#[async_test]
async fn public_client_processes_incoming_offers_while_posting_is_blocked(driver: DefaultDriver) {
    run_backpressure_offer_test(&driver).await;
}
