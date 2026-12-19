// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral tests for virtio-vsock protocol handling, queue lifecycle,
//! half-close, and peer isolation.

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
use virtio::spec::VirtioDeviceType;
use vmcore::interrupt::Interrupt;

const QUEUE_COUNT: u16 = 3;
const RX_QUEUE_INDEX: u16 = 0;
const TX_QUEUE_INDEX: u16 = 1;
const EVENT_QUEUE_INDEX: u16 = 2;
const INVALID_QUEUE_INDEX: u16 = QUEUE_COUNT;

const HOST_PORT: u32 = 1234;
const UNCONNECTED_HOST_PORT: u32 = 65000;
const GUEST_PORT: u32 = 1024;
const PEER_GUEST_PORT: u32 = 1025;
const UNCONNECTED_GUEST_PORT_BASE: u32 = 2000;
const CONN: (u32, u32) = (GUEST_PORT, HOST_PORT);
const PEER_CONN: (u32, u32) = (PEER_GUEST_PORT, HOST_PORT);

const INVALID_SRC_CID: u64 = 17;
const INVALID_DST_CID: u64 = 18;
const RX_BUF_PADDING: u32 = 64;
const FRAGMENT_CHUNK_SIZE: u32 = 2;
const CONFIG_WRITE_PROBE: u32 = 0xdead_beef;
const HALF_CLOSE_PAYLOAD_LEN: usize = 4097;
const TRUNCATED_DECLARED_LEN: u32 = 16;
const SENTINEL_BYTE: u8 = 0x55;

async fn recv_fragmented_reply(
    harness: &mut TestHarness,
    ports: (u32, u32),
    expected_fwd: u32,
    expected_len: usize,
    chunk_size: u32,
) -> Vec<u8> {
    let (guest_port, host_port) = ports;
    let mut received = Vec::new();
    while received.len() < expected_len {
        let (descriptor, address) = harness.post_rx_buffer(HDR_SIZE + chunk_size);
        let (used_descriptor, used_length) = harness.wait_for_rx_used().await;
        assert_eq!(used_descriptor, descriptor);
        let header = harness.read_header(address);
        let (length, forwarded) = (header.len, header.fwd_cnt);
        assert_eq!(
            (
                header.src_cid,
                header.dst_cid,
                header.src_port,
                header.dst_port
            ),
            (VSOCK_CID_HOST, GUEST_CID, host_port, guest_port)
        );
        assert_eq!(used_length, HDR_SIZE + length);
        match header.operation() {
            Operation::CREDIT_UPDATE => {
                assert_eq!((length, forwarded), (0, expected_fwd));
            }
            Operation::RW => {
                assert!((1..=chunk_size).contains(&length));
                received.extend(harness.read_rx_data(address, length));
            }
            op => panic!("unexpected reply packet: {op:?}"),
        }
    }
    received
}

async fn expect_reset(harness: &mut TestHarness, header: &VsockHeader, data: &[u8]) {
    let (_, address) = harness.post_rx_buffer(HDR_SIZE + RX_BUF_PADDING);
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
    let mut expected = Vec::with_capacity(VSOCK_HEADER_SIZE);
    expected.extend_from_slice(&VSOCK_CID_HOST.to_le_bytes());
    expected.extend_from_slice(&GUEST_CID.to_le_bytes());
    expected.extend_from_slice(&header.dst_port.to_le_bytes());
    expected.extend_from_slice(&header.src_port.to_le_bytes());
    expected.extend_from_slice(&0u32.to_le_bytes());
    expected.extend_from_slice(&SocketType::STREAM.0.to_le_bytes());
    expected.extend_from_slice(&Operation::RST.0.to_le_bytes());
    // Zero flags, buf_alloc, and fwd_cnt fields.
    expected.extend_from_slice(&[0; 12]);
    let mut actual = [0; VSOCK_HEADER_SIZE];
    harness.mem.read_at(address, &mut actual).unwrap();
    assert_eq!(actual.as_slice(), expected);
}

async fn expect_op_reset(harness: &mut TestHarness, ports: (u32, u32), op: Operation, data: &[u8]) {
    let header = harness.guest_header(ports.0, ports.1, op, data.len() as u32, 0);
    expect_reset(harness, &header, data).await;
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

async fn send_tx(
    harness: &mut TestHarness,
    ports: (u32, u32),
    op: Operation,
    flags: u32,
    data: &[u8],
) {
    let header = harness.guest_header(ports.0, ports.1, op, data.len() as u32, flags);
    let desc = harness.post_tx_packet(&header, data);
    assert_eq!(harness.wait_for_tx_used().await, (desc, 0));
}

async fn connect_polled(
    driver: &DefaultDriver,
    harness: &mut TestHarness,
    listener: &mut PolledSocket<unix_socket::UnixListener>,
    ports: (u32, u32),
) -> PolledSocket<unix_socket::UnixStream> {
    let stream = harness
        .connect_guest_to_host(listener, ports.0, ports.1)
        .await;
    PolledSocket::new(driver, stream).unwrap()
}

async fn start_rx_err(
    harness: &mut TestHarness,
    idx: u16,
    features: &VirtioDeviceFeatures,
) -> String {
    let r = rx_resources(harness);
    format!(
        "{:#}",
        harness
            .device
            .start_queue(idx, r, features, None)
            .await
            .unwrap_err()
    )
}

// Test: Send packets with invalid CIDs, socket types, and opcodes to the
//       worker.
// Expected: Each malformed header receives a canonical header-only RST and the
//           worker survives.
#[async_test]
async fn malformed_headers_receive_canonical_resets(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    harness.enable().await;
    let base = harness.guest_header(GUEST_PORT, UNCONNECTED_HOST_PORT, Operation::REQUEST, 0, 0);
    let mut cases = [base; 4];
    cases[0].src_cid = INVALID_SRC_CID;
    cases[1].dst_cid = INVALID_DST_CID;
    cases[2].socket_type = u16::MAX;
    cases[3].op = u16::MAX;
    for (index, mut header) in cases.into_iter().enumerate() {
        header.src_port += index as u32;
        expect_reset(&mut harness, &header, &[]).await;
    }
}

// Test: Send connection-scoped control and data packets for an absent peer
//       tuple.
// Expected: Every unconnected operation receives a canonical header-only RST.
#[async_test]
async fn unconnected_control_packets_receive_canonical_resets(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    harness.enable().await;
    let ops = [
        Operation::RESPONSE,
        Operation::SHUTDOWN,
        Operation::RW,
        Operation::CREDIT_UPDATE,
        Operation::CREDIT_REQUEST,
    ];
    for (index, op) in ops.into_iter().enumerate() {
        let ports = (
            UNCONNECTED_GUEST_PORT_BASE + index as u32,
            UNCONNECTED_HOST_PORT,
        );
        expect_op_reset(&mut harness, ports, op, &[]).await;
    }
}

// Test: Send a duplicate connection request for an already established port
//       pair.
// Expected: The old connection is reset, and later data cannot use that
//           connection.
#[async_test]
async fn duplicate_request_removes_the_existing_connection(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(HOST_PORT);
    harness.enable().await;
    let _host = harness
        .connect_guest_to_host(&mut listener, GUEST_PORT, HOST_PORT)
        .await;
    expect_op_reset(&mut harness, CONN, Operation::REQUEST, &[]).await;
    expect_op_reset(&mut harness, CONN, Operation::RW, b"old").await;
}

// Test: Request flow-control credit after a guest-initiated handshake.
// Expected: The reply advertises usable receive capacity and no unreceived
//           bytes.
#[async_test]
async fn credit_request_returns_current_receive_window(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(HOST_PORT);
    harness.enable().await;
    let _host = harness
        .connect_guest_to_host(&mut listener, GUEST_PORT, HOST_PORT)
        .await;
    let (_, address) = harness.post_rx_buffer(HDR_SIZE + RX_BUF_PADDING);
    send_tx(&mut harness, CONN, Operation::CREDIT_REQUEST, 0, &[]).await;
    let (_, length) = harness.wait_for_rx_used().await;
    assert_eq!(length, HDR_SIZE);
    let reply = harness.read_header(address);
    assert_eq!(reply.operation(), Operation::CREDIT_UPDATE);
    assert_eq!(
        (reply.src_cid, reply.dst_cid, reply.src_port, reply.dst_port),
        (VSOCK_CID_HOST, GUEST_CID, HOST_PORT, GUEST_PORT)
    );
    let (capacity, forwarded) = (reply.buf_alloc, reply.fwd_cnt);
    assert!(capacity > 0);
    assert_eq!(forwarded, 0);
}

// Test: Send payload after the guest has shut down its send half.
// Expected: The protocol violation resets the connection rather than
//           forwarding data.
#[async_test]
async fn data_after_send_shutdown_resets_the_connection(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(HOST_PORT);
    harness.enable().await;
    let _host = harness
        .connect_guest_to_host(&mut listener, GUEST_PORT, HOST_PORT)
        .await;
    let flags = ShutdownFlags::new().with_send(true).into_bits();
    send_tx(&mut harness, CONN, Operation::SHUTDOWN, flags, &[]).await;
    expect_op_reset(&mut harness, CONN, Operation::RW, b"late").await;
    expect_op_reset(&mut harness, CONN, Operation::CREDIT_REQUEST, &[]).await;
}

// Test: Query device traits and attempt a guest write to the read-only vsock
//       config register.
// Expected: Traits advertise VSOCK/STREAM/NO_IMPLIED_STREAM with 3 queues, and
//           config writes do not alter guest_cid.
#[async_test]
async fn traits_and_readonly_config_preserve_guest_cid(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let traits = harness.device.traits();
    assert_eq!(traits.device_id, VirtioDeviceType::VSOCK);
    assert_eq!(traits.max_queues, QUEUE_COUNT);
    assert_eq!(
        traits.device_register_length,
        size_of::<VsockConfig>() as u32
    );
    let bank0 = VsockFeaturesBank0::from_bits(traits.device_features.device_specific_low());
    assert!(bank0.stream() && bank0.no_implied_stream());
    harness
        .device
        .write_registers_u32(0, CONFIG_WRITE_PROBE)
        .await;
    let mut cid = [0u8; 8];
    harness.device.read_config(0, &mut cid).await;
    assert_eq!(u64::from_le_bytes(cid), GUEST_CID);
}

// Test: Start queues with an out-of-range index, missing stream feature, or
//       already-started index.
// Expected: Each invalid queue start returns an explicit error without
//           poisoning clean stop.
#[async_test]
async fn invalid_queue_setup_returns_errors(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let features = VirtioDeviceFeatures::new();
    let err = start_rx_err(&mut harness, INVALID_QUEUE_INDEX, &features).await;
    assert!(err.contains("invalid queue index"));
    let bits = VsockFeaturesBank0::new()
        .with_no_implied_stream(true)
        .into_bits();
    let no_stream = VirtioDeviceFeatures::new().with_device_specific_low(bits);
    let err = start_rx_err(&mut harness, RX_QUEUE_INDEX, &no_stream).await;
    assert!(err.contains("guest does not support stream sockets"));
    let r = rx_resources(&harness);
    harness
        .device
        .start_queue(RX_QUEUE_INDEX, r, &features, None)
        .await
        .unwrap();
    let err = start_rx_err(&mut harness, RX_QUEUE_INDEX, &features).await;
    assert!(err.contains("already started"));
    assert!(harness.device.stop_queue(RX_QUEUE_INDEX).await.is_some());
    assert!(harness.device.stop_queue(RX_QUEUE_INDEX).await.is_none());
}

// Test: Stop the receive queue after processing one packet, resume with saved
//       indices, then process another.
// Expected: Saved avail/used indices advance monotonically without replay or
//           loss and all queues stop cleanly.
#[async_test]
async fn queue_restart_preserves_ring_progress(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let features = VirtioDeviceFeatures::new();
    harness.enable().await;
    let op = Operation::CREDIT_REQUEST;
    expect_op_reset(&mut harness, (GUEST_PORT, UNCONNECTED_HOST_PORT), op, &[]).await;
    let state = harness.device.stop_queue(RX_QUEUE_INDEX).await.unwrap();
    assert_eq!((state.avail_index, state.used_index), (1, 1));
    let r = rx_resources(&harness);
    harness
        .device
        .start_queue(RX_QUEUE_INDEX, r, &features, Some(state))
        .await
        .unwrap();
    expect_op_reset(
        &mut harness,
        (PEER_GUEST_PORT, UNCONNECTED_HOST_PORT),
        op,
        &[],
    )
    .await;
    let state = harness.device.stop_queue(RX_QUEUE_INDEX).await.unwrap();
    assert_eq!((state.avail_index, state.used_index), (2, 2));
    for idx in [TX_QUEUE_INDEX, EVENT_QUEUE_INDEX] {
        assert!(harness.device.stop_queue(idx).await.is_some());
        assert!(harness.device.stop_queue(idx).await.is_none());
    }
}

// Test: Queue binary data followed by guest send-only shutdown, drain EOF,
//       then return a reply through 2-byte RX buffers.
// Expected: All queued bytes precede EOF and the opposite direction transfers
//           exact reply bytes with updated credit.
#[async_test]
async fn send_half_close_drains_data_and_keeps_reply_direction_alive(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(HOST_PORT);
    harness.enable().await;
    let mut stream = connect_polled(&driver, &mut harness, &mut listener, CONN).await;
    let payload: Vec<u8> = (0..HALF_CLOSE_PAYLOAD_LEN).map(|i| i as u8).collect();
    let flags = ShutdownFlags::new().with_send(true).into_bits();
    let len = payload.len() as u32;
    let data = harness.guest_header(GUEST_PORT, HOST_PORT, Operation::RW, len, 0);
    let fin = harness.guest_header(GUEST_PORT, HOST_PORT, Operation::SHUTDOWN, 0, flags);
    harness.post_tx_packet(&data, &payload);
    harness.post_tx_packet(&fin, &[]);
    let _ = (
        harness.wait_for_tx_used().await,
        harness.wait_for_tx_used().await,
    );
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, payload);
    let reply = b"ok\0\xff";
    stream.write_all(reply).await.unwrap();
    let rx = recv_fragmented_reply(&mut harness, CONN, len, reply.len(), FRAGMENT_CHUNK_SIZE).await;
    assert_eq!(rx, reply);
}

// Test: Submit oversized and truncated RW payload declarations on an
//       established connection, followed by a valid binary packet.
// Expected: Invalid descriptors complete without forwarding their bytes or
//           breaking the connection; the host receives only the valid packet.
#[async_test]
async fn malformed_payload_lengths_do_not_poison_the_connection(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(HOST_PORT);
    harness.enable().await;
    let mut stream = connect_polled(&driver, &mut harness, &mut listener, CONN).await;
    for declared_length in [u32::MAX, TRUNCATED_DECLARED_LEN] {
        let header = harness.guest_header(GUEST_PORT, HOST_PORT, Operation::RW, declared_length, 0);
        let descriptor = harness.post_tx_packet(&header, b"bad");
        assert_eq!(harness.wait_for_tx_used().await, (descriptor, 0));
    }
    let expected = b"ok\0\xffdata";
    send_tx(&mut harness, CONN, Operation::RW, 0, expected).await;
    let mut received = [0; 8];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, expected);
}

// Test: Reset one of two connections sharing a host port while the peer
//       remains active.
// Expected: The reset socket reaches EOF while the surviving peer delivers
//           exact bytes and credit updates.
#[async_test]
async fn reset_isolates_surviving_peer_on_same_host_port(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(HOST_PORT);
    harness.enable().await;
    let mut old = connect_polled(&driver, &mut harness, &mut listener, CONN).await;
    let mut peer = connect_polled(&driver, &mut harness, &mut listener, PEER_CONN).await;
    send_tx(&mut harness, CONN, Operation::RST, 0, &[]).await;
    assert_eq!(old.read(&mut [0; 1]).await.unwrap(), 0);
    let payload = b"peer\0\xff";
    send_tx(&mut harness, PEER_CONN, Operation::RW, 0, payload).await;
    let mut got = [0; 6];
    peer.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, payload);
    let (desc, addr) = harness.post_rx_buffer(HDR_SIZE);
    assert_eq!(harness.wait_for_rx_used().await, (desc, HDR_SIZE));
    let credit = harness.read_header(addr);
    let summary = (credit.operation(), credit.dst_port, credit.fwd_cnt);
    assert_eq!(summary, (Operation::CREDIT_UPDATE, PEER_GUEST_PORT, 6));
}

// Test: Reconnect on a previously reset tuple and transfer binary data in both
//       directions.
// Expected: The reused tuple transfers fresh TX bytes and receives exact
//           fragmented RX replies.
#[async_test]
async fn reused_tuple_after_reset_transfers_fresh_bidirectional_data(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(HOST_PORT);
    harness.enable().await;
    let mut old = connect_polled(&driver, &mut harness, &mut listener, CONN).await;
    send_tx(&mut harness, CONN, Operation::RST, 0, &[]).await;
    assert_eq!(old.read(&mut [0; 1]).await.unwrap(), 0);
    let mut fresh = connect_polled(&driver, &mut harness, &mut listener, CONN).await;
    let payload = b"new\0\xfe\xff";
    send_tx(&mut harness, CONN, Operation::RW, 0, payload).await;
    let mut got = [SENTINEL_BYTE; 6];
    fresh.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, payload);
    let reply = b"reply\0\xff";
    fresh.write_all(reply).await.unwrap();
    let len = payload.len() as u32;
    let rx = recv_fragmented_reply(&mut harness, CONN, len, reply.len(), FRAGMENT_CHUNK_SIZE).await;
    assert_eq!(rx, reply);
}
