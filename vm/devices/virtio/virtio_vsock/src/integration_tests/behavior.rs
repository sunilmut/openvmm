// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::GUEST_CID;
use super::HDR_SIZE;
use super::QUEUE_SIZE;
use super::RX_AVAIL_ADDR;
use super::RX_DESC_ADDR;
use super::RX_USED_ADDR;
use super::TestHarness;
use crate::spec::*;
use futures::AsyncReadExt;
use futures::AsyncWriteExt;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::socket::PolledSocket;
use test_with_tracing::test;
use virtio::QueueResources;
use virtio::VirtioDevice;
use virtio::queue::QueueParams;
use virtio::spec::VirtioDeviceFeatures;
use vmcore::interrupt::Interrupt;

async fn expect_reset(harness: &mut TestHarness, header: &VsockHeader, data: &[u8]) {
    let (_, address) = harness.post_rx_buffer(HDR_SIZE + 64);
    harness.post_tx_packet(header, data);
    harness.wait_for_tx_used().await;
    let (_, length) = harness.wait_for_rx_used().await;
    assert_eq!(length, HDR_SIZE);
    let reply = harness.read_header(address);
    assert_eq!(
        (reply.src_cid, reply.dst_cid, reply.src_port, reply.dst_port),
        (VSOCK_CID_HOST, GUEST_CID, header.dst_port, header.src_port)
    );
    assert_eq!((reply.operation(), reply.len), (Operation::RST, 0));
    let mut expected = Vec::new();
    expected.extend_from_slice(&2u64.to_le_bytes());
    expected.extend_from_slice(&3u64.to_le_bytes());
    expected.extend_from_slice(&header.dst_port.to_le_bytes());
    expected.extend_from_slice(&header.src_port.to_le_bytes());
    expected.extend_from_slice(&0u32.to_le_bytes());
    expected.extend_from_slice(&1u16.to_le_bytes()); // STREAM
    expected.extend_from_slice(&3u16.to_le_bytes()); // RST
    expected.extend_from_slice(&[0; 12]); // flags and both credit fields
    let mut actual = [0; 44];
    harness.mem.read_at(address, &mut actual).unwrap();
    assert_eq!(actual.as_slice(), expected);
}

fn rx_resources(harness: &TestHarness) -> QueueResources {
    QueueResources {
        params: QueueParams {
            size: QUEUE_SIZE,
            enable: true,
            desc_addr: RX_DESC_ADDR,
            avail_addr: RX_AVAIL_ADDR,
            used_addr: RX_USED_ADDR,
        },
        notify: Interrupt::from_event(harness.rx_interrupt_event.clone()),
        event: harness.rx_queue_event.clone(),
        guest_memory: harness.mem.clone(),
    }
}

// Test: Send invalid addresses/types/operations and control packets for absent peers.
// Expected: Each packet receives a correctly addressed, header-only RST; the worker survives.
#[async_test]
async fn malformed_and_unconnected_packets_get_canonical_resets(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    harness.enable().await;
    let header = harness.guest_header(1024, 65000, Operation::REQUEST, 0, 0);
    let mut malformed = [header; 4];
    malformed[0].src_cid = 17;
    malformed[1].dst_cid = 18;
    malformed[2].socket_type = u16::MAX;
    malformed[3].op = u16::MAX;
    for (index, mut header) in malformed.into_iter().enumerate() {
        header.src_port += index as u32;
        expect_reset(&mut harness, &header, &[]).await;
    }
    for (index, operation) in [
        Operation::RESPONSE,
        Operation::SHUTDOWN,
        Operation::RW,
        Operation::CREDIT_UPDATE,
        Operation::CREDIT_REQUEST,
    ]
    .into_iter()
    .enumerate()
    {
        let header = harness.guest_header(2000 + index as u32, 65000, operation, 0, 0);
        expect_reset(&mut harness, &header, &[]).await;
    }
}

// Test: Send a duplicate connection request for an already established port pair.
// Expected: The old connection is reset, and later data cannot use that connection.
#[async_test]
async fn duplicate_request_removes_the_existing_connection(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(1234);
    harness.enable().await;
    let _host = harness
        .connect_guest_to_host(&mut listener, 1024, 1234)
        .await;
    let duplicate = harness.guest_header(1024, 1234, Operation::REQUEST, 0, 0);
    expect_reset(&mut harness, &duplicate, &[]).await;
    let data = harness.guest_header(1024, 1234, Operation::RW, 3, 0);
    expect_reset(&mut harness, &data, b"old").await;
}

// Test: Request flow-control credit after a guest-initiated handshake.
// Expected: The reply advertises usable receive capacity and no unreceived bytes.
#[async_test]
async fn credit_request_returns_current_receive_window(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(1234);
    harness.enable().await;
    let _host = harness
        .connect_guest_to_host(&mut listener, 1024, 1234)
        .await;
    let (_, address) = harness.post_rx_buffer(HDR_SIZE + 64);
    let header = harness.guest_header(1024, 1234, Operation::CREDIT_REQUEST, 0, 0);
    harness.post_tx_packet(&header, &[]);
    harness.wait_for_tx_used().await;
    let (_, length) = harness.wait_for_rx_used().await;
    assert_eq!(length, HDR_SIZE);
    let reply = harness.read_header(address);
    assert_eq!(reply.operation(), Operation::CREDIT_UPDATE);
    assert_eq!(
        (reply.src_cid, reply.dst_cid, reply.src_port, reply.dst_port),
        (VSOCK_CID_HOST, GUEST_CID, 1234, 1024)
    );
    let (capacity, forwarded) = (reply.buf_alloc, reply.fwd_cnt);
    assert!(capacity > 0);
    assert_eq!(forwarded, 0);
}

// Test: Send payload after the guest has shut down its send half.
// Expected: The protocol violation resets the connection rather than forwarding data.
#[async_test]
async fn data_after_send_shutdown_resets_the_connection(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(1234);
    harness.enable().await;
    let _host = harness
        .connect_guest_to_host(&mut listener, 1024, 1234)
        .await;
    let shutdown = harness.guest_header(
        1024,
        1234,
        Operation::SHUTDOWN,
        0,
        ShutdownFlags::new().with_send(true).into_bits(),
    );
    harness.post_tx_packet(&shutdown, &[]);
    harness.wait_for_tx_used().await;
    let data = harness.guest_header(1024, 1234, Operation::RW, 4, 0);
    expect_reset(&mut harness, &data, b"late").await;
    let credit = harness.guest_header(1024, 1234, Operation::CREDIT_REQUEST, 0, 0);
    expect_reset(&mut harness, &credit, &[]).await;
}

// Test: Reject invalid queue setup, then stop and resume the running receive queue.
// Expected: Errors do not poison setup; saved ring indices resume without replay or loss.
#[async_test]
async fn queue_validation_and_restart_preserve_ring_progress(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let features = VirtioDeviceFeatures::new();
    let resources = rx_resources(&harness);
    let err = harness
        .device
        .start_queue(3, resources, &features, None)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("invalid queue index"));
    let unsupported = VirtioDeviceFeatures::new().with_device_specific_low(
        VsockFeaturesBank0::new()
            .with_no_implied_stream(true)
            .into_bits(),
    );
    let resources = rx_resources(&harness);
    let err = harness
        .device
        .start_queue(0, resources, &unsupported, None)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("guest does not support stream sockets"));
    let resources = rx_resources(&harness);
    harness
        .device
        .start_queue(0, resources, &features, None)
        .await
        .unwrap();
    let resources = rx_resources(&harness);
    let err = harness
        .device
        .start_queue(0, resources, &features, None)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("already started"));
    assert!(harness.device.stop_queue(0).await.is_some());
    assert!(harness.device.stop_queue(0).await.is_none());

    harness.enable().await;
    let header = harness.guest_header(1024, 65000, Operation::CREDIT_REQUEST, 0, 0);
    expect_reset(&mut harness, &header, &[]).await;
    let state = harness.device.stop_queue(0).await.unwrap();
    assert_eq!((state.avail_index, state.used_index), (1, 1));
    let resources = rx_resources(&harness);
    harness
        .device
        .start_queue(0, resources, &features, Some(state))
        .await
        .unwrap();
    let header = harness.guest_header(1025, 65000, Operation::CREDIT_REQUEST, 0, 0);
    expect_reset(&mut harness, &header, &[]).await;
    let state = harness.device.stop_queue(0).await.unwrap();
    assert_eq!((state.avail_index, state.used_index), (2, 2));
    for index in [1, 2] {
        assert!(harness.device.stop_queue(index).await.is_some());
        assert!(harness.device.stop_queue(index).await.is_none());
    }
}

// Test: Queue binary data followed by guest send-only shutdown, drain the host
//       through EOF, then return a reply through small guest receive buffers.
// Expected: All queued bytes precede EOF and the opposite direction remains
//       usable with exact reply bytes, addressing and descriptor lengths.
#[async_test]
async fn send_half_close_drains_data_and_keeps_reply_direction_alive(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(1234);
    harness.enable().await;
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 1234)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    let payload: Vec<u8> = (0..4097).map(|i| i as u8).collect();
    let data = harness.guest_header(1024, 1234, Operation::RW, payload.len() as u32, 0);
    harness.post_tx_packet(&data, &payload);
    let shutdown = harness.guest_header(
        1024,
        1234,
        Operation::SHUTDOWN,
        0,
        ShutdownFlags::new().with_send(true).into_bits(),
    );
    harness.post_tx_packet(&shutdown, &[]);
    harness.wait_for_tx_used().await;
    harness.wait_for_tx_used().await;
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, payload);

    let reply = b"ok\0\xff";
    stream.write_all(reply).await.unwrap();
    let mut received = Vec::new();
    while received.len() < reply.len() {
        let (_, address) = harness.post_rx_buffer(HDR_SIZE + 2);
        let (_, used_length) = harness.wait_for_rx_used().await;
        let header = harness.read_header(address);
        let (length, forwarded) = (header.len, header.fwd_cnt);
        assert_eq!(
            (
                header.src_cid,
                header.dst_cid,
                header.src_port,
                header.dst_port
            ),
            (VSOCK_CID_HOST, GUEST_CID, 1234, 1024)
        );
        assert_eq!(used_length, HDR_SIZE + length);
        match header.operation() {
            Operation::CREDIT_UPDATE => {
                assert_eq!(length, 0);
                assert_eq!(forwarded, payload.len() as u32);
            }
            Operation::RW => {
                assert!((1..=2).contains(&length));
                received.extend(harness.read_rx_data(address, length));
            }
            op => panic!("unexpected packet after guest send-only shutdown: {op:?}"),
        }
    }
    assert_eq!(received, reply);
}

// Test: Submit oversized and truncated RW payload declarations on an established
//       connection, followed by a valid binary packet.
// Expected: Invalid descriptors complete without forwarding their bytes or
//       breaking the connection; the host receives only the valid packet.
#[async_test]
async fn malformed_payload_lengths_do_not_poison_the_connection(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(1234);
    harness.enable().await;
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 1234)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    for declared_length in [u32::MAX, 16] {
        let header = harness.guest_header(1024, 1234, Operation::RW, declared_length, 0);
        let descriptor = harness.post_tx_packet(&header, b"bad");
        assert_eq!(harness.wait_for_tx_used().await, (descriptor, 0));
    }

    let expected = b"ok\0\xffdata";
    let header = harness.guest_header(1024, 1234, Operation::RW, expected.len() as u32, 0);
    let descriptor = harness.post_tx_packet(&header, expected);
    assert_eq!(harness.wait_for_tx_used().await, (descriptor, 0));
    let mut received = [0; 8];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, expected);
}

// Test: Reset one of two connections sharing a host port, then reconnect using
//       the reset tuple while the other connection remains open.
// Expected: The reset socket reaches EOF, the other peer retains its bytes,
//       and the reused tuple transfers fresh binary data in both directions.
#[async_test]
async fn reset_isolates_peers_and_reused_tuple_transfers_fresh_data(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(1234);
    harness.enable().await;
    let old = harness
        .connect_guest_to_host(&mut listener, 1024, 1234)
        .await;
    let peer = harness
        .connect_guest_to_host(&mut listener, 1025, 1234)
        .await;
    let mut old = PolledSocket::new(&driver, old).unwrap();
    let mut peer = PolledSocket::new(&driver, peer).unwrap();

    let reset = harness.guest_header(1024, 1234, Operation::RST, 0, 0);
    let descriptor = harness.post_tx_packet(&reset, &[]);
    assert_eq!(harness.wait_for_tx_used().await, (descriptor, 0));
    let mut eof = [0; 1];
    assert_eq!(old.read(&mut eof).await.unwrap(), 0);

    let payload = b"peer\0\xff";
    let data = harness.guest_header(1025, 1234, Operation::RW, payload.len() as u32, 0);
    let descriptor = harness.post_tx_packet(&data, payload);
    assert_eq!(harness.wait_for_tx_used().await, (descriptor, 0));
    let mut received = [0; 6];
    peer.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, payload);
    let (descriptor, address) = harness.post_rx_buffer(HDR_SIZE);
    assert_eq!(harness.wait_for_rx_used().await, (descriptor, HDR_SIZE));
    let credit = harness.read_header(address);
    assert_eq!(
        (
            credit.src_cid,
            credit.dst_cid,
            credit.src_port,
            credit.dst_port
        ),
        (2, 3, 1234, 1025)
    );
    assert_eq!(
        (credit.operation(), credit.len),
        (Operation::CREDIT_UPDATE, 0)
    );
    let forwarded = credit.fwd_cnt;
    assert_eq!(forwarded, payload.len() as u32);

    let fresh = harness
        .connect_guest_to_host(&mut listener, 1024, 1234)
        .await;
    let mut fresh = PolledSocket::new(&driver, fresh).unwrap();
    let payload = b"new\0\xfe\xff";
    let data = harness.guest_header(1024, 1234, Operation::RW, payload.len() as u32, 0);
    let descriptor = harness.post_tx_packet(&data, payload);
    assert_eq!(harness.wait_for_tx_used().await, (descriptor, 0));
    received.fill(0x55);
    fresh.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, payload);

    let reply = b"reply\0\xff";
    fresh.write_all(reply).await.unwrap();
    let mut received = Vec::new();
    while received.len() < reply.len() {
        let (descriptor, address) = harness.post_rx_buffer(HDR_SIZE + 2);
        let (used_descriptor, used_length) = harness.wait_for_rx_used().await;
        assert_eq!(used_descriptor, descriptor);
        let header = harness.read_header(address);
        assert_eq!(
            (
                header.src_cid,
                header.dst_cid,
                header.src_port,
                header.dst_port
            ),
            (2, 3, 1234, 1024)
        );
        let (length, forwarded) = (header.len, header.fwd_cnt);
        assert_eq!(used_length, HDR_SIZE + length);
        assert_eq!(forwarded, payload.len() as u32);
        match header.operation() {
            Operation::CREDIT_UPDATE => assert_eq!(length, 0),
            Operation::RW => {
                assert!((1..=2).contains(&length));
                received.extend(harness.read_rx_data(address, length));
            }
            operation => panic!("unexpected reply on reused tuple: {operation:?}"),
        }
    }
    assert_eq!(received, reply);
}
