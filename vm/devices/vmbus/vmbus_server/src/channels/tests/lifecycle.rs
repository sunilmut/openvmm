// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Channel retargeting, reopen, GPADL fragment, trust, and pause tests.

use super::*;
use test_with_tracing::test;

fn opened_channel(version: Version) -> (TestEnv, OfferId) {
    let mut env = TestEnv::new();
    let id = env.offer(1);
    env.connect(version, FeatureFlags::new());
    env.c().handle_request_offers().unwrap();
    env.open(1);
    assert!(matches!(env.recv.try_recv().unwrap(), (offer, Action::Open(..)) if offer == id));
    env.c().open_complete(id, 0);
    env.notifier.messages.clear();
    (env, id)
}

fn retarget(env: &mut TestEnv, vp: u32) {
    env.send_message(in_msg(
        protocol::MessageType::MODIFY_CHANNEL,
        protocol::ModifyChannel {
            channel_id: ChannelId(1),
            target_vp: vp,
        },
    ));
}

fn send_gpadl_header(env: &mut TestEnv, channel_id: u32, gpadl_id: u32, len: u16, data: &[u8]) {
    let mut header = in_msg(
        protocol::MessageType::GPADL_HEADER,
        protocol::GpadlHeader {
            channel_id: ChannelId(channel_id),
            gpadl_id: GpadlId(gpadl_id),
            count: 1,
            len,
        },
    );
    header.data.extend_from_slice(data);
    env.send_message(header);
}

fn send_gpadl_body(env: &mut TestEnv, gpadl_id: u32, data: &[u8]) {
    let mut body = in_msg(
        protocol::MessageType::GPADL_BODY,
        protocol::GpadlBody {
            rsvd: 0,
            gpadl_id: GpadlId(gpadl_id),
        },
    );
    body.data.extend_from_slice(data);
    env.send_message(body);
}

fn check_restore_open_case(completed: bool) {
    let mut env = TestEnv::new();
    let id = env.offer(1);
    env.connect(Version::Copper, FeatureFlags::new());
    env.c().handle_request_offers().unwrap();
    env.c()
        .handle_open_channel(&protocol::OpenChannel2 {
            open_channel: protocol::OpenChannel {
                channel_id: ChannelId(1),
                open_id: 17,
                ring_buffer_gpadl_id: GpadlId(42),
                target_vp: 3,
                downstream_ring_buffer_page_offset: 2,
                user_data: [0x5a; 120].into(),
            },
            ..FromZeros::new_zeroed()
        })
        .unwrap();
    if completed {
        env.c().open_complete(id, 0);
    }
    let mut restored = TestEnv::new();
    let id = restored.offer(1);
    restored.c().restore(env.server.save()).unwrap();
    let params = restored.server.get_restore_open_params(id).unwrap();
    assert_eq!(params.channel_id, ChannelId(1));
    assert_eq!(params.open_data.ring_gpadl_id, GpadlId(42));
    assert_eq!(params.open_data.ring_offset, 2);
    assert_eq!(params.open_data.target_vp, Some(3));
    assert_eq!(params.open_data.user_data, [0x5a; 120].into());
    restored.c().restore_channel(id, true).unwrap();
    if completed {
        assert!(restored.notifier.messages.is_empty());
    } else {
        let response: protocol::OpenResult = restored.notifier.get_message();
        assert_eq!(
            (response.channel_id, response.open_id, response.status),
            (ChannelId(1), 17, 0)
        );
    }
    restored.close(1).unwrap();
    assert!(matches!(restored.recv.try_recv().unwrap(), (offer, Action::Close) if offer == id));
}

fn check_padded_gpadl(fragmented: bool) {
    let mut env = TestEnv::new();
    let offer = env.offer(1);
    env.connect(Version::Copper, FeatureFlags::new());
    env.c().handle_request_offers().unwrap();
    env.notifier.messages.clear();
    let expected = [8192u64, 0x81, 0x34];
    let mut hdr_data = if fragmented {
        expected[..2].as_bytes().to_vec()
    } else {
        expected.as_bytes().to_vec()
    };
    if !fragmented {
        hdr_data.resize(
            protocol::MAX_MESSAGE_SIZE - size_of::<protocol::GpadlHeader>() - 8,
            0xff,
        );
    }
    send_gpadl_header(&mut env, 1, 57, 24, &hdr_data);
    if fragmented {
        assert!(matches!(
            env.recv.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        assert!(env.notifier.messages.is_empty());
        let mut body_data = expected[2..].as_bytes().to_vec();
        body_data.resize(
            protocol::MAX_MESSAGE_SIZE - size_of::<protocol::GpadlBody>() - 8,
            0xff,
        );
        send_gpadl_body(&mut env, 57, &body_data);
    }
    let (actual_offer, action) = env.recv.try_recv().unwrap();
    assert_eq!(actual_offer, offer);
    let Action::Gpadl(id, count, pages) = action else {
        panic!("expected firmware mapping");
    };
    assert_eq!((id, count), (GpadlId(57), 1));
    assert_eq!(pages, expected);
    assert!(env.notifier.messages.is_empty());
    env.c()
        .gpadl_create_complete(offer, GpadlId(57), protocol::STATUS_SUCCESS);
    env.notifier
        .check_message(OutgoingMessage::new(&protocol::GpadlCreated {
            channel_id: ChannelId(1),
            gpadl_id: GpadlId(57),
            status: protocol::STATUS_SUCCESS,
        }));
}

fn assert_gpadl_action(
    env: &mut TestEnv,
    expected_offer: OfferId,
    gpadl_id: u32,
    expected: &[u64],
) {
    let (offer, action) = env.recv.try_recv().unwrap();
    assert_eq!(offer, expected_offer);
    let Action::Gpadl(id, count, pages) = action else {
        panic!("expected GPADL action");
    };
    assert_eq!((id, count), (GpadlId(gpadl_id), 1));
    assert_eq!(pages, expected);
}

// Test: Retarget an Iron channel while a previous retarget is pending.
// Expected: Overlap is ignored, status survives, and later retargets work.
#[test]
fn modern_retarget_waits_for_completion_before_accepting_another_request() {
    let (mut env, id) = opened_channel(Version::Iron);
    retarget(&mut env, 7);
    assert!(
        matches!(env.recv.try_recv().unwrap(), (o, Action::Modify { target_vp: 7 }) if o == id)
    );
    retarget(&mut env, 9);
    assert!(matches!(
        env.recv.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    env.c().modify_channel_complete(id, -42);
    let resp: protocol::ModifyChannelResponse = env.notifier.get_message();
    assert_eq!((resp.channel_id, resp.status), (ChannelId(1), -42));
    retarget(&mut env, 11);
    assert!(
        matches!(env.recv.try_recv().unwrap(), (o, Action::Modify { target_vp: 11 }) if o == id)
    );
    env.c().modify_channel_complete(id, 0);
    let resp: protocol::ModifyChannelResponse = env.notifier.get_message();
    assert_eq!((resp.channel_id, resp.status), (ChannelId(1), 0));
}

fn assert_recv_empty(env: &mut TestEnv) {
    assert!(matches!(
        env.recv.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
}

fn assert_retarget_action(env: &mut TestEnv, id: OfferId, vp: u32) {
    assert!(
        matches!(env.recv.try_recv().unwrap(), (o, Action::Modify { target_vp }) if o == id && target_vp == vp)
    );
}

fn complete_gpadl_ok(env: &mut TestEnv, offer: OfferId, channel_id: u32, gpadl_id: u32) {
    env.c()
        .gpadl_create_complete(offer, GpadlId(gpadl_id), protocol::STATUS_SUCCESS);
    env.notifier
        .check_message(OutgoingMessage::new(&protocol::GpadlCreated {
            channel_id: ChannelId(channel_id),
            gpadl_id: GpadlId(gpadl_id),
            status: protocol::STATUS_SUCCESS,
        }));
}

fn queue_reopen_request(env: &mut TestEnv) {
    env.c()
        .handle_open_channel(&protocol::OpenChannel2 {
            open_channel: protocol::OpenChannel {
                channel_id: ChannelId(1),
                open_id: 23,
                target_vp: 9,
                ring_buffer_gpadl_id: GpadlId(77),
                ..FromZeros::new_zeroed()
            },
            ..FromZeros::new_zeroed()
        })
        .unwrap();
}

fn assert_reopen_and_complete(env: &mut TestEnv, id: OfferId) {
    let (offer, Action::Open(params, _)) = env.recv.try_recv().unwrap() else {
        panic!("expected reopen");
    };
    assert_eq!(offer, id);
    assert_eq!(params.open_data.target_vp, Some(9));
    assert_eq!(params.open_data.ring_gpadl_id, GpadlId(77));
    env.c().open_complete(id, 0);
    let resp: protocol::OpenResult = env.notifier.get_message();
    assert_eq!(
        (resp.channel_id, resp.open_id, resp.status),
        (ChannelId(1), 23, 0)
    );
}

fn restore_single_offer(saved: SavedState) -> (TestEnv, OfferId) {
    let mut restored = TestEnv::new();
    let id = restored.offer(1);
    restored.c().restore(saved).unwrap();
    (restored, id)
}

fn assert_invalid_retarget(env: &mut TestEnv, target_vp: u32, check: impl FnOnce(ChannelError)) {
    let msg = in_msg(
        protocol::MessageType::MODIFY_CHANNEL,
        protocol::ModifyChannel {
            channel_id: ChannelId(1),
            target_vp,
        },
    );
    check(env.try_send_message(msg).unwrap_err());
    let resp: protocol::ModifyChannelResponse = env.notifier.get_message();
    assert_eq!(
        (resp.channel_id, resp.status),
        (ChannelId(1), protocol::STATUS_UNSUCCESSFUL)
    );
    assert_recv_empty(env);
}

fn trusted_msg<T: VmbusMessage + IntoBytes + Immutable + KnownLayout>(
    message_type: protocol::MessageType,
    msg: T,
) -> SynicMessage {
    in_msg_ex(message_type, msg, false, true)
}

fn offer_and_connect_two() -> (TestEnv, OfferId, OfferId) {
    let mut env = TestEnv::new();
    let first = env.offer(1);
    let second = env.offer(2);
    env.connect(Version::Copper, FeatureFlags::new());
    env.c().handle_request_offers().unwrap();
    env.notifier.messages.clear();
    (env, first, second)
}

// Test: Save an older channel with queued retargets, then restore it.
// Expected: Restore keeps active target; completion delivers latest queued VP.
#[test]
fn legacy_retarget_coalesces_pending_targets_across_restore() {
    let (mut env, id) = opened_channel(Version::Win10Rs5);
    retarget(&mut env, 7);
    assert_retarget_action(&mut env, id, 7);
    retarget(&mut env, 9);
    retarget(&mut env, 11);
    assert_recv_empty(&mut env);
    let (mut restored, id) = restore_single_offer(env.server.save());
    let vp = restored
        .server
        .get_restore_open_params(id)
        .unwrap()
        .open_data
        .target_vp;
    assert_eq!(vp, Some(7));
    restored.c().restore_channel(id, true).unwrap();
    restored.c().modify_channel_complete(id, 0);
    assert_retarget_action(&mut restored, id, 11);
    restored.c().modify_channel_complete(id, 0);
    assert!(restored.notifier.messages.is_empty());
    assert_recv_empty(&mut restored);
    let (again, id) = restore_single_offer(restored.server.save());
    let vp = again
        .server
        .get_restore_open_params(id)
        .unwrap()
        .open_data
        .target_vp;
    assert_eq!(vp, Some(11));
}

// Test: Disable interrupts via ModifyChannel or retarget a closed channel.
// Expected: Both fail with typed errors without issuing device work.
#[test]
fn invalid_retargets_report_failure_without_device_work() {
    let (mut env, id) = opened_channel(Version::Iron);
    assert_invalid_retarget(&mut env, protocol::VP_INDEX_DISABLE_INTERRUPT, |err| {
        assert!(matches!(err, ChannelError::InvalidTargetVp));
    });
    env.close(1).unwrap();
    assert!(matches!(env.recv.try_recv().unwrap(), (o, Action::Close) if o == id));
    env.c().close_complete(id);
    assert_invalid_retarget(&mut env, 3, |err| {
        assert!(matches!(err, ChannelError::InvalidChannelState));
    });
}

// Test: Restore opening or open channels with nonzero ring/user parameters.
// Expected: Restore params retain values; pending open sends one reply.
#[test]
fn restore_preserves_open_parameters_and_completes_pending_opens() {
    for completed in [false, true] {
        check_restore_open_case(completed);
    }
}

// Test: Restore a closing channel after the guest queued a new open.
// Expected: Closed device reopens with the queued open request parameters.
#[test]
fn restore_reopens_a_closed_device_with_the_queued_request() {
    let (mut env, _) = opened_channel(Version::Copper);
    env.close(1).unwrap();
    queue_reopen_request(&mut env);
    let (mut restored, id) = restore_single_offer(env.server.save());
    let vp = restored
        .server
        .get_restore_open_params(id)
        .unwrap()
        .open_data
        .target_vp;
    assert_eq!(vp, Some(0));
    restored.c().restore_channel(id, false).unwrap();
    assert_reopen_and_complete(&mut restored, id);
}

fn assert_restore_pair_err(
    env: &mut TestEnv,
    id: OfferId,
    open: bool,
    check: impl Fn(RestoreError),
) {
    check(env.server.get_restore_open_params(id).unwrap_err());
    check(env.c().restore_channel(id, open).unwrap_err());
}

// Test: Restore missing, closed, and duplicate device states.
// Expected: Typed errors reject mismatches; valid closed restore works once.
#[test]
fn restore_rejects_missing_mismatched_and_duplicate_device_state() {
    let mut fresh = TestEnv::new();
    let id = fresh.offer(1);
    assert_restore_pair_err(&mut fresh, id, true, |e| {
        assert!(matches!(e, RestoreError::MissingChannel(_)));
    });
    fresh.c().restore_channel(id, false).unwrap();
    fresh.connect(Version::Copper, FeatureFlags::new());
    fresh.c().handle_request_offers().unwrap();
    let (mut restored, id) = restore_single_offer(fresh.server.save());
    assert_restore_pair_err(&mut restored, id, true, |e| {
        assert!(matches!(e, RestoreError::MismatchedOpenState(_)));
    });
    restored.c().restore_channel(id, false).unwrap();
    assert_restore_pair_err(&mut restored, id, false, |e| {
        assert!(matches!(e, RestoreError::AlreadyRestored(_)));
    });
}

// Test: Query restorable GPADLs across creation and teardown stages.
// Expected: Accepted/offered stay; incomplete, tearing-down, and peers drop.
#[test]
fn device_restore_gpadls_preserve_acceptance_and_filter_unavailable_mappings() {
    let (mut env, id, other) = offer_and_connect_two();
    for (channel, gpadl, offer) in [(1, 10, id), (2, 11, other), (1, 14, id)] {
        env.gpadl(channel, gpadl);
        env.c().gpadl_create_complete(offer, GpadlId(gpadl), 0);
    }
    env.gpadl(1, 12);
    send_gpadl_header(&mut env, 1, 13, 24, [8192u64, 0].as_bytes());
    env.teardown_gpadl(1, 14);
    let mut mappings = env.server.channel_gpadls(id);
    mappings.sort_by_key(|m| m.request.id.0);
    assert_eq!(mappings.len(), 2);
    for (m, (expected, accepted)) in mappings.iter().zip([(10, true), (12, false)]) {
        assert_eq!(
            (m.request.id, m.accepted, m.request.count),
            (GpadlId(expected), accepted, 1)
        );
        assert_eq!(m.request.buf, [1, 0]);
    }
}

fn open_channel_with_guest_routing(env: &mut TestEnv, id: OfferId) {
    let open = protocol::OpenChannel2 {
        open_channel: protocol::OpenChannel {
            channel_id: ChannelId(1),
            target_vp: 7,
            ring_buffer_gpadl_id: GpadlId(42),
            ..FromZeros::new_zeroed()
        },
        event_flag: 91,
        connection_id: 0x1234,
        flags: protocol::OpenChannelFlags::new().with_redirect_interrupt(true),
    };
    env.c().handle_open_channel(&open).unwrap();
    env.c().open_complete(id, 0);
}

// Test: Restore guest-selected interrupt IDs and redirection flags.
// Expected: Device restore params preserve negotiated IDs and flags.
#[test]
fn restore_preserves_guest_selected_interrupt_routing() {
    let mut env = TestEnv::new();
    let id = env.offer(1);
    let flags = FeatureFlags::new()
        .with_guest_specified_signal_parameters(true)
        .with_channel_interrupt_redirection(true);
    env.connect(Version::Copper, flags);
    env.c().handle_request_offers().unwrap();
    open_channel_with_guest_routing(&mut env, id);
    let (restored, id) = restore_single_offer(env.server.save());
    let p = restored.server.get_restore_open_params(id).unwrap();
    assert_eq!(p.open_data.target_vp, Some(7));
    assert_eq!(
        (p.open_data.event_flag, p.open_data.connection_id),
        (91, 0x1234)
    );
    assert_eq!((p.event_flag, p.connection_id), (91, 0x1234));
    assert!(p.flags.redirect_interrupt());
}

// Test: Reuse an incomplete GPADL ID on another channel, then finish original.
// Expected: Collision fails cleanly; other channel can reuse ID once done.
#[test]
fn incomplete_gpadl_ids_cannot_mix_ranges_from_different_channels() {
    let (mut env, first, second) = offer_and_connect_two();
    for ch in [1, 2] {
        send_gpadl_header(&mut env, ch, 42, 24, [8192u64, 0].as_bytes());
    }
    let resp: protocol::GpadlCreated = env.notifier.get_message();
    assert_eq!(
        (resp.channel_id, resp.gpadl_id, resp.status),
        (ChannelId(2), GpadlId(42), protocol::STATUS_UNSUCCESSFUL)
    );
    assert_recv_empty(&mut env);
    send_gpadl_body(&mut env, 42, [1u64].as_bytes());
    assert_gpadl_action(&mut env, first, 42, &[8192, 0, 1]);
    complete_gpadl_ok(&mut env, first, 1, 42);
    env.gpadl(2, 42);
    assert_gpadl_action(&mut env, second, 42, &[1, 0]);
    complete_gpadl_ok(&mut env, second, 2, 42);
}

fn pause_and_reject_close(env: &mut TestEnv) {
    env.send_message(trusted_msg(protocol::MessageType::PAUSE, protocol::Pause));
    let _: protocol::PauseResponse = env.notifier.get_message();
    let close = trusted_msg(
        protocol::MessageType::CLOSE_CHANNEL,
        protocol::CloseChannel {
            channel_id: ChannelId(1),
        },
    );
    assert!(matches!(
        env.try_send_message(close),
        Err(ChannelError::Paused)
    ));
    assert!(env.notifier.messages.is_empty());
    assert_recv_empty(env);
}

// Test: Send untrusted messages on a trusted link and traffic while paused.
// Expected: Rejections preserve state; trusted resume restores normal opens.
#[test]
fn trust_and_pause_rejections_preserve_the_connection_until_valid_resume() {
    let mut env = TestEnv::new();
    let id = env.offer(1);
    env.connect_trusted(Version::Copper, FeatureFlags::new().with_pause_resume(true));
    let untrusted = in_msg(
        protocol::MessageType::REQUEST_OFFERS,
        protocol::RequestOffers {},
    );
    assert!(matches!(
        env.try_send_message(untrusted),
        Err(ChannelError::UntrustedMessage)
    ));
    assert!(env.notifier.messages.is_empty());
    let req = trusted_msg(
        protocol::MessageType::REQUEST_OFFERS,
        protocol::RequestOffers {},
    );
    env.send_message(req);
    env.notifier.messages.clear();
    pause_and_reject_close(&mut env);
    env.send_message(trusted_msg(protocol::MessageType::RESUME, protocol::Resume));
    let open = protocol::OpenChannel {
        channel_id: ChannelId(1),
        ..FromZeros::new_zeroed()
    };
    env.send_message(trusted_msg(protocol::MessageType::OPEN_CHANNEL, open));
    assert!(matches!(env.recv.try_recv().unwrap(), (o, Action::Open(..)) if o == id));
    env.c().open_complete(id, 0);
    assert_eq!(env.notifier.get_message::<protocol::OpenResult>().status, 0);
}

// IGNORED: Validation rejects the page pair before marking the connection as
//          modifying. The failure handler then panics instead of replying.
//
// Test: Send ModifyConnection with only one monitor-page address.
// Expected: Guest receives failure without panicking or backend mapping.
#[test]
#[ignore = "one-sided monitor-page update panics in complete_modify_connection"]
fn malformed_monitor_page_update_reports_failure_without_panicking() {
    let mut env = TestEnv::new();
    env.connect(
        Version::Copper,
        FeatureFlags::new().with_modify_connection(true),
    );
    env.send_message(in_msg(
        protocol::MessageType::MODIFY_CONNECTION,
        protocol::ModifyConnection {
            child_to_parent_monitor_page_gpa: 0x5000,
            parent_to_child_monitor_page_gpa: 0,
        },
    ));
    let response: protocol::ModifyConnectionResponse = env.notifier.get_message();
    assert_eq!(
        response.connection_state,
        protocol::ConnectionState::FAILED_UNKNOWN_FAILURE
    );
    assert!(env.notifier.modify_requests.is_empty());
}

// Test: Queue a new channel open while the device completes the prior close.
// Expected: Reopen waits for close completion and uses the new parameters.
#[test]
fn queued_reopen_waits_for_the_previous_device_close() {
    let (mut env, id) = opened_channel(Version::Copper);
    env.close(1).unwrap();
    assert!(matches!(env.recv.try_recv().unwrap(), (offer, Action::Close) if offer == id));
    queue_reopen_request(&mut env);
    assert_recv_empty(&mut env);
    env.c().close_complete(id);
    assert_reopen_and_complete(&mut env, id);
}

// Test: Send a discontiguous GPADL across a full header, full body, short body.
// Expected: Complete page order reaches device; reply waits for acceptance.
#[test]
fn full_sized_gpadl_fragments_preserve_page_order_and_defer_completion() {
    let mut env = TestEnv::new();
    let offer = env.offer(1);
    env.connect(Version::Copper, FeatureFlags::new());
    env.c().handle_request_offers().unwrap();
    env.notifier.messages.clear();
    let hdr_max = protocol::GpadlHeader::MAX_DATA_VALUES;
    let body_max = protocol::GpadlBody::MAX_DATA_VALUES;
    let page_count = (hdr_max + body_max) as u64;
    let mut range = vec![page_count * 4096];
    range.extend((0..page_count).rev().map(|p| 0x100 + p * 3));
    let len = u16::try_from(range.as_bytes().len()).unwrap();
    send_gpadl_header(&mut env, 1, 57, len, range[..hdr_max].as_bytes());
    for pages in range[hdr_max..].chunks(body_max) {
        assert_recv_empty(&mut env);
        assert!(env.notifier.messages.is_empty());
        send_gpadl_body(&mut env, 57, pages.as_bytes());
    }
    assert_gpadl_action(&mut env, offer, 57, &range);
    assert_recv_empty(&mut env);
    assert!(env.notifier.messages.is_empty());
    complete_gpadl_ok(&mut env, offer, 1, 57);
}

// Test: Receive full-sized firmware GPADLs padded beyond the declared range.
// Expected: Padding never becomes pages; acceptance gates the reply.
#[test]
fn padded_wire_gpadls_preserve_only_the_declared_range() {
    for fragmented in [false, true] {
        check_padded_gpadl(fragmented);
    }
}

// Test: Release one channel while it and a peer hold partial GPADLs.
// Expected: Peer finishes unchanged; released ID can start a fresh range.
#[test]
fn release_discards_only_the_released_channels_partial_gpadl() {
    let (mut env, _, peer) = offer_and_connect_two();
    for (ch, id, page) in [(1, 41, 0x81u64), (2, 42, 0x34)] {
        send_gpadl_header(&mut env, ch, id, 24, [8192u64, page].as_bytes());
    }
    env.send_message(in_msg(
        protocol::MessageType::REL_ID_RELEASED,
        protocol::RelIdReleased {
            channel_id: ChannelId(1),
        },
    ));
    send_gpadl_body(&mut env, 42, [0x35u64].as_bytes());
    assert_gpadl_action(&mut env, peer, 42, &[8192, 0x34, 0x35]);
    complete_gpadl_ok(&mut env, peer, 2, 42);
    // A second independent channel can claim the freed incomplete GPADL ID.
    env.gpadl(2, 41);
    assert_gpadl_action(&mut env, peer, 41, &[1, 0]);
    complete_gpadl_ok(&mut env, peer, 2, 41);
}
