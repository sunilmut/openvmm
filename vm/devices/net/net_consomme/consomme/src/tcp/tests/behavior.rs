// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TCP receive autotuning and host-abort reset behavior unit tests.

use super::ConsommeParams;
use super::DefaultDriver;
use super::TcpControl;
use super::TcpTestHarness;
use super::parse_tcp_packet;
use crate::TcpBufferBounds;
use std::task::Poll;
use std::time::Duration;
use test_with_tracing::test;

fn syn_window_scale(harness: &TcpTestHarness) -> u8 {
    harness
        .client
        .received_packets
        .lock()
        .iter()
        .filter_map(|bytes| TcpTestHarness::is_tcp_packet(bytes))
        .find(|tcp| tcp.control == TcpControl::Syn)
        .unwrap()
        .window_scale
        .unwrap()
}

async fn poll_for_rst(harness: TcpTestHarness) -> Vec<u8> {
    let TcpTestHarness {
        mut consomme,
        mut client,
        host_stream,
        ..
    } = harness;
    socket2::SockRef::from(host_stream.get())
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(host_stream);
    std::future::poll_fn(|cx| {
        consomme.access(&mut client).poll(cx);
        client
            .received_packets
            .lock()
            .iter()
            .find(|bytes| {
                TcpTestHarness::is_tcp_packet(bytes)
                    .is_some_and(|tcp| tcp.control == TcpControl::Rst)
            })
            .cloned()
            .map_or(Poll::Pending, Poll::Ready)
    })
    .await
}

// Test: Fill and drain a guest-to-host receive window near capacity twice.
// Expected: Payload survives and advertised window grows 16 -> 32 -> 64 KiB.
#[pal_async::async_test]
async fn receive_autotuning_grows_the_advertised_window_without_losing_bytes(
    driver: DefaultDriver,
) {
    let mut params = ConsommeParams::new().unwrap();
    params.tcp_rx_buffer = TcpBufferBounds {
        initial: 16 * 1024,
        max: 64 * 1024,
    };
    let mut harness = TcpTestHarness::connect_with_params(driver, params).await;
    let scale = syn_window_scale(&harness);
    harness.buf.resize(65536, 0);
    for (length, expected_window) in [(13_000, 32 * 1024), (26_000, 64 * 1024)] {
        harness.clear_guest_packets();
        let payload = vec![0x5a; length];
        harness.send_data_next(&payload);
        let mut received = Vec::new();
        harness
            .poll_until_host_read(&mut received, payload.len())
            .await;
        assert_eq!(received, payload);
        let ack_seq = harness.guest_seq;
        let pkt = harness
            .poll_until_guest_packet(|t| t.ack_number == Some(ack_seq))
            .await;
        let (_, _, ack) = parse_tcp_packet(&pkt);
        assert_eq!(usize::from(ack.window_len) << scale, expected_window);
    }
}

// Test: Abort host TCP sockets during open traffic and after host FIN.
// Expected: Guest receives RST acknowledging its sequence with empty payload.
#[pal_async::async_test]
async fn host_socket_aborts_reset_open_and_half_closed_guest_flows(driver: DefaultDriver) {
    for half_closed in [false, true] {
        let mut harness = TcpTestHarness::connect(driver.clone()).await;
        if half_closed {
            harness.host_shutdown_write();
            harness
                .poll_until_guest_packet(|tcp| tcp.control == TcpControl::Fin)
                .await;
        }
        harness.clear_guest_packets();
        let expected_ack = harness.guest_seq;
        let packet = poll_for_rst(harness).await;
        let (_, _, reset) = parse_tcp_packet(&packet);
        assert_eq!(reset.ack_number, Some(expected_ack));
        assert!(reset.payload.is_empty());
    }
}
