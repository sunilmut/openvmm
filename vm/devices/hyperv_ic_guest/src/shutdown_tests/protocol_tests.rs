// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Protocol unit tests for `ShutdownGuestChannel` covering version selection,
//! renegotiation, shutdown RPC flag/status mapping, and malformed packets.

use super::FRAMEWORK_VERSION_1;
use super::FRAMEWORK_VERSION_3;
use super::SHUTDOWN_VERSION_1;
use super::SHUTDOWN_VERSION_3;
use super::SHUTDOWN_VERSION_3_1;
use super::SHUTDOWN_VERSION_3_2;
use super::ShutdownGuestChannel;
use super::ShutdownGuestIc;
use super::ShutdownParams;
use super::ShutdownResult;
use super::ShutdownType;
use super::Status;
use super::with_timeout;
use futures::FutureExt;
use hyperv_ic_protocol::Header;
use hyperv_ic_protocol::HeaderFlags;
use hyperv_ic_protocol::MAX_MESSAGE_SIZE;
use hyperv_ic_protocol::MessageType;
use hyperv_ic_protocol::NegotiateMessage;
use hyperv_ic_protocol::Version;
use hyperv_ic_protocol::shutdown::ShutdownFlags;
use hyperv_ic_protocol::shutdown::ShutdownMessage;
use mesh::rpc::Rpc;
use pal_async::DefaultDriver;
use pal_async::async_test;
use test_with_tracing::test;
use vmbus_async::async_dgram::AsyncRecvExt;
use vmbus_async::pipe::MessagePipe;
use vmbus_channel::connected_async_channels;
use vmbus_ring::FlatRingMem;
use vmbus_ring::RingMem;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

fn pair() -> (ShutdownGuestChannel<FlatRingMem>, MessagePipe<FlatRingMem>) {
    let (guest, host) = connected_async_channels(16384);
    (
        ShutdownGuestChannel::new(MessagePipe::new(guest).unwrap()),
        MessagePipe::new(host).unwrap(),
    )
}

fn negotiation(framework: &[Version], message: &[Version], transaction: bool) -> Vec<u8> {
    let body = NegotiateMessage {
        framework_version_count: framework.len() as u16,
        message_version_count: message.len() as u16,
        ..FromZeros::new_zeroed()
    };
    let header = Header {
        message_type: MessageType::VERSION_NEGOTIATION,
        message_size: (size_of_val(&body) + size_of_val(framework) + size_of_val(message)) as u16,
        transaction_id: 0x51,
        flags: HeaderFlags::new()
            .with_request(true)
            .with_transaction(transaction),
        ..FromZeros::new_zeroed()
    };
    [
        header.as_bytes(),
        body.as_bytes(),
        framework.as_bytes(),
        message.as_bytes(),
    ]
    .concat()
}

async fn receive<M: RingMem + Unpin>(driver: &DefaultDriver, host: &mut MessagePipe<M>) -> Vec<u8> {
    let mut buffer = vec![0; MAX_MESSAGE_SIZE];
    let length = with_timeout(driver, host.recv(&mut buffer)).await.unwrap();
    buffer.truncate(length);
    buffer
}

fn negotiation_response(expected: [Version; 2], transaction: bool) -> Vec<u8> {
    let body = NegotiateMessage {
        framework_version_count: 1,
        message_version_count: 1,
        ..FromZeros::new_zeroed()
    };
    let header = Header {
        message_type: MessageType::VERSION_NEGOTIATION,
        message_size: (size_of_val(&body) + size_of_val(&expected)) as u16,
        transaction_id: 0x51,
        status: Status::SUCCESS,
        flags: HeaderFlags::new()
            .with_transaction(transaction)
            .with_response(true),
        ..FromZeros::new_zeroed()
    };
    [header.as_bytes(), body.as_bytes(), expected.as_bytes()].concat()
}

fn shutdown_packet(restart: bool, hibernate: bool, force: bool) -> Vec<u8> {
    let body = ShutdownMessage {
        reason_code: 0x8000_0000,
        timeout_secs: 7,
        flags: ShutdownFlags::new()
            .with_restart(restart)
            .with_hibernate(hibernate)
            .with_force(force),
        message: [0; 2048],
    };
    let header = Header {
        message_type: MessageType::SHUTDOWN,
        message_size: size_of_val(&body) as u16,
        transaction_id: 0x2a,
        flags: HeaderFlags::new().with_request(true).with_transaction(true),
        ..FromZeros::new_zeroed()
    };
    [header.as_bytes(), body.as_bytes()].concat()
}

fn shutdown_response(status: Status) -> Vec<u8> {
    Header {
        framework_version: FRAMEWORK_VERSION_1,
        message_version: SHUTDOWN_VERSION_3_1,
        message_type: MessageType::SHUTDOWN,
        transaction_id: 0x2a,
        status,
        flags: HeaderFlags::new()
            .with_response(true)
            .with_transaction(true),
        ..FromZeros::new_zeroed()
    }
    .as_bytes()
    .to_vec()
}

fn assert_no_output(
    host: &mut MessagePipe<FlatRingMem>,
    notifier: &mut mesh::Receiver<Rpc<ShutdownParams, ShutdownResult>>,
) {
    assert!(host.recv(&mut [0; 4096]).now_or_never().is_none());
    assert!(notifier.recv().now_or_never().is_none());
}

async fn run_shutdown_case(
    driver: &DefaultDriver,
    channel: &mut ShutdownGuestChannel<FlatRingMem>,
    host: &mut MessagePipe<FlatRingMem>,
    ic: &ShutdownGuestIc,
    notifier: &mut mesh::Receiver<Rpc<ShutdownParams, ShutdownResult>>,
    flags: (bool, bool, bool),
    expected_type: ShutdownType,
    result: ShutdownResult,
    expected_status: Status,
) {
    let packet = shutdown_packet(flags.0, flags.1, flags.2);
    with_timeout(driver, async {
        futures::join!(channel.handle_host_message(&packet, ic), async {
            notifier.recv().await.unwrap().handle_sync(|params| {
                assert_eq!(
                    std::mem::discriminant(&params.shutdown_type),
                    std::mem::discriminant(&expected_type)
                );
                assert_eq!(params.force, flags.2);
                result
            });
        });
    })
    .await;
    assert_eq!(
        receive(driver, host).await,
        shutdown_response(expected_status)
    );
    assert!(notifier.recv().now_or_never().is_none());
}

struct ProtocolHarness {
    channel: ShutdownGuestChannel<FlatRingMem>,
    host: MessagePipe<FlatRingMem>,
    ic: ShutdownGuestIc,
    notifier: mesh::Receiver<Rpc<ShutdownParams, ShutdownResult>>,
}

impl ProtocolHarness {
    fn new() -> Self {
        let (channel, host) = pair();
        let mut ic = ShutdownGuestIc::new();
        let notifier = ic.get_shutdown_notifier();
        Self {
            channel,
            host,
            ic,
            notifier,
        }
    }

    async fn negotiate(
        &mut self,
        driver: &DefaultDriver,
        framework: &[Version],
        message: &[Version],
        expected: [Version; 2],
        transaction: bool,
    ) {
        let pkt = negotiation(framework, message, transaction);
        self.channel.handle_host_message(&pkt, &self.ic).await;
        assert_eq!(
            receive(driver, &mut self.host).await,
            negotiation_response(expected, transaction)
        );
    }

    async fn negotiate_default(&mut self, driver: &DefaultDriver) {
        self.negotiate(
            driver,
            &[FRAMEWORK_VERSION_1],
            &[SHUTDOWN_VERSION_3_1],
            [FRAMEWORK_VERSION_1, SHUTDOWN_VERSION_3_1],
            true,
        )
        .await;
    }

    async fn run_shutdown(
        &mut self,
        driver: &DefaultDriver,
        flags: (bool, bool, bool),
        expected_type: ShutdownType,
        result: ShutdownResult,
        expected_status: Status,
    ) {
        run_shutdown_case(
            driver,
            &mut self.channel,
            &mut self.host,
            &self.ic,
            &mut self.notifier,
            flags,
            expected_type,
            result,
            expected_status,
        )
        .await;
    }

    async fn run_rpc_cancel_step(&mut self, driver: &DefaultDriver, cancel: bool) {
        let pkt = shutdown_packet(false, false, false);
        with_timeout(driver, async {
            futures::join!(self.channel.handle_host_message(&pkt, &self.ic), async {
                let req = self.notifier.recv().await.unwrap();
                assert!(self.host.recv(&mut [0; 4096]).now_or_never().is_none());
                if cancel {
                    drop(req);
                } else {
                    req.handle_sync(|_| ShutdownResult::Ok);
                }
            });
        })
        .await;
        let want = if cancel {
            Status::FAIL
        } else {
            Status::SUCCESS
        };
        assert_eq!(
            receive(driver, &mut self.host).await,
            shutdown_response(want)
        );
        self.assert_no_output();
    }

    fn assert_no_output(&mut self) {
        assert_no_output(&mut self.host, &mut self.notifier);
    }
}

fn shutdown_flag_cases() -> [((bool, bool, bool), ShutdownType, ShutdownResult, Status); 4] {
    [
        (
            (false, false, false),
            ShutdownType::PowerOff,
            ShutdownResult::Ok,
            Status::SUCCESS,
        ),
        (
            (true, false, true),
            ShutdownType::Reboot,
            ShutdownResult::Failed(0x8007_0005),
            Status(0x8007_0005),
        ),
        (
            (false, true, false),
            ShutdownType::Hibernate,
            ShutdownResult::NotReady,
            Status::FAIL,
        ),
        (
            (true, true, true),
            ShutdownType::Reboot,
            ShutdownResult::AlreadyInProgress,
            Status::FAIL,
        ),
    ]
}

// Test: Negotiate shuffled/duplicate supported versions, then renegotiate an
// older version on the same live channel.
// Expected: Replies select the newest offered versions independently, preserve
// transaction flags, and later negotiation replaces the active versions.
#[async_test]
async fn version_negotiation_selects_latest_and_supports_renegotiation(driver: DefaultDriver) {
    let mut h = ProtocolHarness::new();
    let fw = [
        FRAMEWORK_VERSION_1,
        FRAMEWORK_VERSION_3,
        FRAMEWORK_VERSION_1,
    ];
    let msg = [
        SHUTDOWN_VERSION_3_1,
        SHUTDOWN_VERSION_1,
        SHUTDOWN_VERSION_3_2,
        SHUTDOWN_VERSION_3,
        SHUTDOWN_VERSION_3_2,
    ];
    let v3_2 = [FRAMEWORK_VERSION_3, SHUTDOWN_VERSION_3_2];
    h.negotiate(&driver, &fw, &msg, v3_2, true).await;
    let v1 = [FRAMEWORK_VERSION_1, SHUTDOWN_VERSION_1];
    h.negotiate(&driver, &[v1[0]], &[v1[1]], v1, false).await;
}

// Test: Forward power-off, reboot, hibernate, and force flags with each result.
// Expected: Flag precedence and statuses map to exact response headers.
#[async_test]
async fn shutdown_rpc_flags_and_results_map_to_exact_replies(driver: DefaultDriver) {
    let mut h = ProtocolHarness::new();
    h.negotiate_default(&driver).await;
    for (flags, ty, res, status) in shutdown_flag_cases() {
        h.run_shutdown(&driver, flags, ty, res, status).await;
    }
}

// Test: Drop a single shutdown RPC, recover with a live RPC, then drop the
// notifier channel entirely.
// Expected: No reply precedes RPC completion; dropped RPC yields FAIL without
// breaking later requests; a closed notifier returns FAIL without hanging.
#[async_test]
async fn shutdown_rpc_drop_recovers_and_disconnected_notifier_fails(driver: DefaultDriver) {
    let mut h = ProtocolHarness::new();
    h.negotiate_default(&driver).await;
    h.run_rpc_cancel_step(&driver, true).await;
    h.run_rpc_cancel_step(&driver, false).await;
    drop(h.notifier);
    let pkt = shutdown_packet(false, false, true);
    with_timeout(&driver, h.channel.handle_host_message(&pkt, &h.ic)).await;
    assert_eq!(
        receive(&driver, &mut h.host).await,
        shutdown_response(Status::FAIL)
    );
}

// Test: Send unnegotiated shutdown, truncated headers/negotiation prefixes,
// and an unknown message type before negotiating.
// Expected: Every invalid packet yields no reply or notification.
#[async_test]
async fn malformed_pre_negotiation_packets_produce_no_output(_driver: DefaultDriver) {
    let mut h = ProtocolHarness::new();
    let shutdown = shutdown_packet(false, false, false);
    h.channel.handle_host_message(&shutdown, &h.ic).await;
    h.assert_no_output();
    for len in 0..size_of::<Header>() {
        h.channel.handle_host_message(&vec![0; len], &h.ic).await;
        h.assert_no_output();
    }
    let neg = negotiation(&[FRAMEWORK_VERSION_1], &[SHUTDOWN_VERSION_3_1], true);
    for len in 0..size_of::<NegotiateMessage>() {
        let slice = &neg[..size_of::<Header>() + len];
        h.channel.handle_host_message(slice, &h.ic).await;
        h.assert_no_output();
    }
    let unknown = Header {
        message_type: MessageType(0xffff),
        ..FromZeros::new_zeroed()
    };
    h.channel
        .handle_host_message(unknown.as_bytes(), &h.ic)
        .await;
    h.assert_no_output();
}

// Test: Send truncated shutdown bodies after negotiation, then a valid request.
// Expected: Truncated bodies produce no output; the valid request succeeds.
#[async_test]
async fn truncated_shutdown_bodies_do_not_notify_and_recover(driver: DefaultDriver) {
    let mut h = ProtocolHarness::new();
    h.negotiate_default(&driver).await;
    let pkt = shutdown_packet(false, false, false);
    for len in [0, 1, size_of::<ShutdownMessage>() - 1] {
        let slice = &pkt[..size_of::<Header>() + len];
        h.channel.handle_host_message(slice, &h.ic).await;
        h.assert_no_output();
    }
    let (flags, ty) = ((false, false, false), ShutdownType::PowerOff);
    run_shutdown_case(
        &driver,
        &mut h.channel,
        &mut h.host,
        &h.ic,
        &mut h.notifier,
        flags,
        ty,
        ShutdownResult::Ok,
        Status::SUCCESS,
    )
    .await;
    h.assert_no_output();
}

#[cfg(target_os = "linux")]
#[path = "lifecycle_tests.rs"]
mod lifecycle_tests;
