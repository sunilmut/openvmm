// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for `net_packet_capture` covering capture lifecycle, PCAP-NG
//! snapshots, writer failure handling, stream chaining, and cancellation.

use crate::OperationData;
use crate::PacketCaptureEndpoint;
use crate::PacketCaptureEndpointControl;
use crate::PacketCaptureOperation;
use crate::PacketCaptureParams;
use crate::StartData;
use futures::FutureExt;
use futures::future::Either;
use guestmem::GuestMemory;
use net_backend::BufferAccess;
use net_backend::Endpoint;
use net_backend::EndpointAction;
use net_backend::Queue;
use net_backend::QueueConfig;
use net_backend::RxId;
use net_backend::TxId;
use net_backend::TxMetadata;
use net_backend::TxSegment;
use net_backend::TxSegmentType;
use net_backend::loopback::LoopbackEndpoint;
use net_backend::tests::Bufs;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pcap_file::DataLink;
use pcap_file::pcapng::Block;
use pcap_file::pcapng::PcapNgReader;
use std::io;
use std::io::Cursor;
use std::io::Write;
use std::sync::Arc;
use std::task::Context;
use std::task::Waker;
use std::time::Duration;
use test_with_tracing::test;

#[derive(Clone, Debug, Default)]
struct Capture(Arc<parking_lot::Mutex<Output>>);

#[derive(Debug, Default)]
struct Output {
    bytes: Vec<u8>,
    fail: bool,
}

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut output = self.0.lock();
        if output.fail {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        output.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn endpoint() -> (PacketCaptureEndpoint, PacketCaptureEndpointControl) {
    PacketCaptureEndpoint::new(Box::new(LoopbackEndpoint::new()), "capture-test".into())
}

fn start(snaplen: u32, writers: Vec<Capture>) -> PacketCaptureParams<Capture> {
    PacketCaptureParams {
        operation: PacketCaptureOperation::Start,
        op_data: Some(OperationData::OpStartData(StartData { snaplen, writers })),
    }
}

fn stop() -> PacketCaptureParams<Capture> {
    PacketCaptureParams {
        operation: PacketCaptureOperation::Stop,
        op_data: None,
    }
}

fn pool_with(offset: u64, payload: &[u8]) -> Bufs {
    let memory = GuestMemory::allocate(16384);
    memory.write_at(offset, payload).unwrap();
    Bufs::new(memory)
}

// Drive the public endpoint action future while its control request runs.
async fn apply(
    endpoint: &mut PacketCaptureEndpoint,
    control: &PacketCaptureEndpointControl,
    params: PacketCaptureParams<Capture>,
) -> (PacketCaptureParams<Capture>, Option<EndpointAction>) {
    let request = Box::pin(control.packet_capture(params));
    let action = Box::pin(endpoint.wait_for_endpoint_action());
    match futures::future::select(request, action).await {
        Either::Left((reply, action)) => (reply.unwrap(), action.now_or_never()),
        Either::Right((action, reply)) => (reply.await.unwrap(), Some(action)),
    }
}

async fn queues(
    endpoint: &mut PacketCaptureEndpoint,
    driver: &DefaultDriver,
) -> Vec<Box<dyn Queue>> {
    let mut queues = Vec::new();
    endpoint
        .get_queues(
            vec![QueueConfig {
                driver: Box::new(driver.clone()),
                enabled_rx_offloads: Default::default(),
            }],
            None,
            &mut queues,
        )
        .await
        .unwrap();
    assert_eq!(queues.len(), 1);
    queues
}

fn packet(gpa: u64, len: u32, id: u32) -> TxSegment {
    TxSegment {
        ty: TxSegmentType::Head(TxMetadata {
            id: TxId(id),
            segment_count: 1,
            flags: Default::default(),
            len,
            l2_len: 0,
            l3_len: 0,
            l4_len: 0,
            transport_header_offset: 0,
            max_segment_size: 0,
            vlan: None,
        }),
        gpa,
        len,
    }
}

fn multi_seg_head(gpa: u64, head_len: u32, total_len: u32, count: u8, id: u32) -> TxSegment {
    let mut head = packet(gpa, total_len, id);
    head.len = head_len;
    let TxSegmentType::Head(metadata) = &mut head.ty else {
        unreachable!();
    };
    metadata.segment_count = count;
    head
}

// Decode PCAP-NG output rather than checking capture private state.
fn decode(capture: &Capture) -> (Vec<u32>, Vec<(u32, Vec<u8>)>) {
    let bytes = capture.0.lock().bytes.clone();
    let mut reader = PcapNgReader::new(Cursor::new(bytes)).unwrap();
    let mut interfaces = Vec::new();
    let mut packets = Vec::new();
    while let Some(block) = reader.next_block() {
        match block.unwrap() {
            Block::InterfaceDescription(interface) => {
                assert_eq!(interface.linktype, DataLink::ETHERNET);
                interfaces.push(interface.snaplen);
            }
            Block::EnhancedPacket(packet) => {
                assert_eq!(packet.interface_id, 0);
                assert!(packet.timestamp > Duration::ZERO);
                packets.push((packet.original_len, packet.data.into_owned()));
            }
            block => panic!("unexpected capture block: {block:?}"),
        }
    }
    (interfaces, packets)
}

fn assert_delivered_packets(queue: &mut dyn Queue, pool: &mut Bufs, count: usize, expected: &[u8]) {
    let mut received = vec![RxId(99); count + 1];
    assert_eq!(queue.rx_poll(pool, &mut received).unwrap(), count);
    for (index, id) in received[..count].iter().enumerate() {
        assert_eq!(id.0, index as u32);
        assert_eq!(pool.rx_metadata(*id).unwrap().len, expected.len());
        let mut delivered = vec![0; expected.len()];
        pool.guest_memory()
            .read_at(u64::from(id.0) * 2048, &mut delivered)
            .unwrap();
        assert_eq!(delivered, expected);
    }
}

async fn check_transmit_snapshot(driver: &DefaultDriver, snaplen: u32) {
    let (mut endpoint, control) = endpoint();
    let capture = Capture::default();
    apply(
        &mut endpoint,
        &control,
        start(snaplen, vec![capture.clone()]),
    )
    .await;
    let memory = GuestMemory::allocate(16384);
    memory.write_at(8192, b"abc").unwrap();
    memory.write_at(9000, b"def").unwrap();
    let mut pool = Bufs::new(memory);
    let segments = [
        packet(0, 0, 0),
        multi_seg_head(8192, 3, 6, 2, 1),
        TxSegment {
            ty: TxSegmentType::Tail,
            gpa: 9000,
            len: 3,
        },
        packet(9000, 3, 2),
    ];
    let mut queues = queues(&mut endpoint, driver).await;
    queues[0].rx_avail(&mut pool, &[RxId(0), RxId(1), RxId(2)]);
    assert_eq!(queues[0].tx_avail(&mut pool, &segments).unwrap(), (true, 4));
    let (interfaces, packets) = decode(&capture);
    if snaplen == 0 {
        assert!(interfaces.is_empty() && packets.is_empty());
    } else {
        assert_eq!(interfaces, [snaplen]);
        let limit = snaplen as usize;
        assert_eq!(
            packets,
            [
                (6, b"abcdef"[..6.min(limit)].to_vec()),
                (3, b"def"[..3.min(limit)].to_vec()),
            ]
        );
    }
    drop(queues);
    endpoint.stop().await;
}

async fn check_receive_snapshot(driver: &DefaultDriver, snaplen: u32) {
    let (mut endpoint, control) = endpoint();
    let capture = Capture::default();
    apply(
        &mut endpoint,
        &control,
        start(snaplen, vec![capture.clone()]),
    )
    .await;
    let payload = vec![0x5a; 2048];
    let mut pool = pool_with(8192, &payload);
    let mut queues = queues(&mut endpoint, driver).await;
    let queue = &mut queues[0];
    queue.update_target_vp(3).await;
    let mut cx = Context::from_waker(Waker::noop());
    assert!(queue.poll_ready(&mut cx, &mut pool).is_pending());
    queue.rx_avail(&mut pool, &[RxId(0)]);
    let tx = queue.tx_avail(&mut pool, &[packet(8192, 2048, 1)]).unwrap();
    assert_eq!(tx, (true, 1));
    assert!(queue.poll_ready(&mut cx, &mut pool).is_ready());
    assert_delivered_packets(&mut **queue, &mut pool, 1, &payload);
    assert_eq!(queue.tx_poll(&mut pool, &mut [TxId(0)]).unwrap(), 0);
    let (interfaces, packets) = decode(&capture);
    if snaplen == 0 {
        assert!(interfaces.is_empty() && packets.is_empty());
    } else {
        assert_eq!(interfaces, [snaplen]);
        assert_eq!(
            packets,
            vec![(2048, payload[..2048.min(snaplen as usize)].to_vec()); 2]
        );
    }
    drop(queues);
    endpoint.stop().await;
}

async fn check_writer_failure(driver: &DefaultDriver, successful_packets: usize) {
    let (mut endpoint, control) = endpoint();
    let capture = Capture::default();
    apply(&mut endpoint, &control, start(64, vec![capture.clone()])).await;
    let mut pool = pool_with(8192, b"packet");
    let mut queues = queues(&mut endpoint, driver).await;
    let queue = &mut queues[0];
    queue.rx_avail(&mut pool, &[RxId(0), RxId(1), RxId(2)]);
    if successful_packets == 1 {
        queue.tx_avail(&mut pool, &[packet(8192, 6, 0)]).unwrap();
    }
    capture.0.lock().fail = true;
    assert_eq!(
        queue.tx_avail(&mut pool, &[packet(8192, 6, 1)]).unwrap(),
        (true, 1)
    );
    let before = capture.0.lock().bytes.clone();
    capture.0.lock().fail = false;
    assert_eq!(
        queue.tx_avail(&mut pool, &[packet(8192, 6, 2)]).unwrap(),
        (true, 1)
    );
    assert_eq!(capture.0.lock().bytes, before);
    assert_delivered_packets(&mut **queue, &mut pool, successful_packets + 2, b"packet");
    assert_eq!(decode(&capture).1.len(), successful_packets);
    apply(&mut endpoint, &control, stop()).await;
    drop(queues);
    endpoint.stop().await;
}

fn tx_one(queue: &mut dyn Queue, pool: &mut Bufs, gpa: u64, len: u32, id: u32) {
    assert_eq!(
        queue.tx_avail(pool, &[packet(gpa, len, id)]).unwrap(),
        (true, 1)
    );
}

fn remaining_writers(reply: PacketCaptureParams<Capture>) -> Vec<Capture> {
    let Some(OperationData::OpStartData(data)) = reply.op_data else {
        panic!("start lost its stream data");
    };
    data.writers
}

fn three_fragment_pool_and_segments(payload: &[u8; 19]) -> (Bufs, [TxSegment; 3]) {
    let memory = GuestMemory::allocate(16384);
    memory.write_at(8190, &payload[..5]).unwrap();
    memory.write_at(12291, &payload[5..16]).unwrap();
    memory.write_at(9000, &payload[16..]).unwrap();
    let segments = [
        multi_seg_head(8190, 5, 19, 3, 7),
        TxSegment {
            ty: TxSegmentType::Tail,
            gpa: 12291,
            len: 11,
        },
        TxSegment {
            ty: TxSegmentType::Tail,
            gpa: 9000,
            len: 3,
        },
    ];
    (Bufs::new(memory), segments)
}

// Test: Query stream needs and send invalid or disconnected control requests.
// Expected: Queries add one stream; invalid inputs and a closed endpoint fail.
#[async_test]
async fn control_validation_and_stream_accounting(_driver: DefaultDriver) {
    let (endpoint, control) = endpoint();
    let query = control
        .packet_capture(PacketCaptureParams::<Capture> {
            operation: PacketCaptureOperation::Query,
            op_data: Some(OperationData::OpQueryData(4)),
        })
        .await
        .unwrap();
    assert!(matches!(query.op_data, Some(OperationData::OpQueryData(5))));
    for operation in [PacketCaptureOperation::Query, PacketCaptureOperation::Start] {
        let params = PacketCaptureParams::<Capture> {
            operation,
            op_data: None,
        };
        let err = control.packet_capture(params).await.unwrap_err();
        assert!(err.to_string().contains("Expecting operational data"));
    }
    let err = control
        .packet_capture(start(64, Vec::new()))
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "Insufficient streams");
    drop(endpoint);
    let err = control.packet_capture(stop()).await.unwrap_err();
    assert!(err.to_string().contains("channel closed"), "{err}");
}

// Test: Start, replace, and stop capture while keeping remaining streams.
// Expected: Only enable/disable edges request restart; replaced writers get
// fresh headers and stop halts further recording.
#[async_test]
async fn capture_lifecycle_preserves_streams_and_restart_edges(driver: DefaultDriver) {
    let (mut endpoint, control) = endpoint();
    assert!(apply(&mut endpoint, &control, stop()).await.1.is_none());
    let (first, second) = (Capture::default(), Capture::default());
    let req = start(7, vec![first.clone(), second.clone()]);
    let (reply, action) = apply(&mut endpoint, &control, req).await;
    assert_eq!(action, Some(EndpointAction::RestartRequired));
    let writers = remaining_writers(reply);
    assert_eq!(writers.len(), 1);
    let mut pool = pool_with(8192, b"packet");
    let mut queues = queues(&mut endpoint, &driver).await;
    queues[0].rx_avail(&mut pool, &[RxId(0), RxId(1), RxId(2)]);
    tx_one(&mut *queues[0], &mut pool, 8192, 6, 1);
    assert_eq!(decode(&first), (vec![7], vec![(6, b"packet".to_vec())]));
    assert!(
        apply(&mut endpoint, &control, start(3, writers))
            .await
            .1
            .is_none()
    );
    tx_one(&mut *queues[0], &mut pool, 8192, 6, 2);
    assert_eq!(decode(&second), (vec![3], vec![(6, b"pac".to_vec())]));
    let (_, action) = apply(&mut endpoint, &control, stop()).await;
    assert_eq!(action, Some(EndpointAction::RestartRequired));
    tx_one(&mut *queues[0], &mut pool, 8192, 6, 3);
    assert_eq!(decode(&second).1.len(), 1);
    drop(queues);
    endpoint.stop().await;
}

// Test: Capture scattered TX packets with zero, short, exact, and long limits.
// Expected: PCAP records keep each captured prefix and original wire length.
#[async_test]
async fn transmit_snapshots_preserve_scatter_order_and_packet_boundaries(driver: DefaultDriver) {
    for snaplen in [0, 3, 6, 12] {
        check_transmit_snapshot(&driver, snaplen).await;
    }
}

// Test: Poll loopback RX buffers with zero, short, exact, and long snaplens.
// Expected: RX delivery and packet bytes survive capture with full lengths.
#[async_test]
async fn receive_capture_keeps_data_delivery_and_snapshot_lengths(driver: DefaultDriver) {
    for snaplen in [0, 5, 2048, 4096] {
        check_receive_snapshot(&driver, snaplen).await;
    }
}

// Test: Fail the writer on interface creation or after one recorded packet.
// Expected: Traffic keeps flowing and capture stays disabled after recovery.
#[async_test]
async fn writer_failure_disables_capture_without_stopping_network_traffic(driver: DefaultDriver) {
    for successful_packets in [0, 1] {
        check_writer_failure(&driver, successful_packets).await;
    }
}

// Test: Pass start streams through two endpoints in sequence.
// Expected: Each owns one stream; stopping the first leaves the second's
// capture and packet delivery unaffected.
#[async_test]
async fn chained_capture_streams_remain_independent(driver: DefaultDriver) {
    let ((mut first, first_ctrl), (mut second, second_ctrl)) = (endpoint(), endpoint());
    let (first_cap, second_cap) = (Capture::default(), Capture::default());
    let req = start(3, vec![first_cap.clone(), second_cap.clone()]);
    let (rem, act1) = apply(&mut first, &first_ctrl, req).await;
    let (rem, act2) = apply(&mut second, &second_ctrl, rem).await;
    assert_eq!(act1, Some(EndpointAction::RestartRequired));
    assert_eq!(act2, Some(EndpointAction::RestartRequired));
    assert!(remaining_writers(rem).is_empty());
    let mut first_q = queues(&mut first, &driver).await;
    let mut second_q = queues(&mut second, &driver).await;
    let mut first_pool = pool_with(8192, b"first!");
    let mut second_pool = pool_with(8192, b"second");
    first_q[0].rx_avail(&mut first_pool, &[RxId(0)]);
    second_q[0].rx_avail(&mut second_pool, &[RxId(0), RxId(1)]);
    tx_one(&mut *first_q[0], &mut first_pool, 8192, 6, 1);
    tx_one(&mut *second_q[0], &mut second_pool, 8192, 6, 2);
    assert_eq!(decode(&first_cap), (vec![3], vec![(6, b"fir".to_vec())]));
    assert_eq!(decode(&second_cap), (vec![3], vec![(6, b"sec".to_vec())]));
    let (_, stop_act) = apply(&mut first, &first_ctrl, stop()).await;
    assert_eq!(stop_act, Some(EndpointAction::RestartRequired));
    tx_one(&mut *second_q[0], &mut second_pool, 8192, 6, 3);
    assert_eq!(decode(&first_cap), (vec![3], vec![(6, b"fir".to_vec())]));
    assert_eq!(
        decode(&second_cap),
        (vec![3], vec![(6, b"sec".to_vec()); 2])
    );
    assert_delivered_packets(&mut *second_q[0], &mut second_pool, 2, b"second");
}

// Test: Cancel an action waiter and the reply to an already submitted start.
// Expected: A subsequent waiter processes accepted work and records packets.
#[async_test]
async fn cancelled_waiters_preserve_accepted_capture_work(driver: DefaultDriver) {
    let (mut endpoint, control) = endpoint();
    assert!(endpoint.wait_for_endpoint_action().now_or_never().is_none());
    let capture = Capture::default();
    let mut request = Box::pin(control.packet_capture(start(6, vec![capture.clone()])));
    assert!(request.as_mut().now_or_never().is_none());
    drop(request);
    assert_eq!(
        endpoint.wait_for_endpoint_action().await,
        EndpointAction::RestartRequired
    );
    let mut pool = pool_with(8192, b"packet");
    let mut capture_queues = queues(&mut endpoint, &driver).await;
    capture_queues[0].rx_avail(&mut pool, &[RxId(0)]);
    let tx = capture_queues[0]
        .tx_avail(&mut pool, &[packet(8192, 6, 1)])
        .unwrap();
    assert_eq!(tx, (true, 1));
    assert_eq!(decode(&capture), (vec![6], vec![(6, b"packet".to_vec())]));
    drop(capture_queues);
    endpoint.stop().await;
}

// Test: Create a fresh endpoint and forward traffic without starting capture.
// Expected: Stop is a no-op and loopback packets deliver normally.
#[async_test]
async fn fresh_endpoint_starts_with_capture_disabled(driver: DefaultDriver) {
    let (mut fresh, fresh_control) = endpoint();
    assert!(apply(&mut fresh, &fresh_control, stop()).await.1.is_none());
    let mut pool = pool_with(8192, b"packet");
    let mut fresh_queues = queues(&mut fresh, &driver).await;
    fresh_queues[0].rx_avail(&mut pool, &[RxId(0)]);
    let tx = fresh_queues[0]
        .tx_avail(&mut pool, &[packet(8192, 6, 2)])
        .unwrap();
    assert_eq!(tx, (true, 1));
    assert_delivered_packets(&mut *fresh_queues[0], &mut pool, 1, b"packet");
    drop(fresh_queues);
    fresh.stop().await;
}

// Test: Use a disabled capture endpoint for ordinary loopback traffic.
// Expected: Capabilities, VF errors, and loopback data match the inner backend.
#[async_test]
async fn disabled_capture_preserves_endpoint_and_queue_contracts(driver: DefaultDriver) {
    let (mut endpoint, _control) = endpoint();
    assert_eq!(endpoint.endpoint_type(), "loopback");
    assert!(endpoint.is_ordered() && !endpoint.tx_offload_support().tcp);
    assert_eq!(endpoint.multiqueue_support().indirection_table_size, 64);
    assert!(!endpoint.tx_fast_completions());
    assert_eq!(endpoint.link_speed(), 10_000_000_000);
    let set_err = endpoint.set_data_path_to_guest_vf(true).await.unwrap_err();
    assert_eq!(set_err.to_string(), "Unsupported in current endpoint");
    let get_err = endpoint.get_data_path_to_guest_vf().await.unwrap_err();
    assert_eq!(get_err.to_string(), "Unsupported in current endpoint");
    let mut pool = pool_with(8192, b"plain");
    let mut queues = queues(&mut endpoint, &driver).await;
    queues[0].rx_avail(&mut pool, &[RxId(0)]);
    let tx = queues[0]
        .tx_avail(&mut pool, &[packet(8192, 5, 1)])
        .unwrap();
    assert_eq!(tx, (true, 1));
    assert_delivered_packets(&mut *queues[0], &mut pool, 1, b"plain");
    drop(queues);
    endpoint.stop().await;
}

// IGNORED: Capture startup unwraps a failed section-header write. Reproduced
// unignored with a BrokenPipe writer; production changes are out of scope.
// Test: Fail the writer before the initial capture section header is written.
// Expected: Starting capture returns an error instead of panicking.
#[async_test]
#[ignore = "capture startup panics when the initial writer operation fails"]
async fn initial_writer_failure_is_reported_without_panicking(_driver: DefaultDriver) {
    let (_endpoint, control) = endpoint();
    let capture = Capture::default();
    capture.0.lock().fail = true;
    assert!(
        control
            .packet_capture(start(64, vec![capture]))
            .await
            .is_err()
    );
}

// IGNORED: Stream accounting uses unchecked addition. Reproduced unignored
// with u32::MAX; production changes are out of scope.
// Test: Query one extra capture stream when the running count is u32::MAX.
// Expected: The query rejects overflow instead of panicking or wrapping.
#[async_test]
#[ignore = "stream-count query panics or wraps instead of rejecting overflow"]
async fn stream_count_overflow_is_reported_without_panicking(_driver: DefaultDriver) {
    let (_endpoint, control) = endpoint();
    assert!(
        control
            .packet_capture(PacketCaptureParams::<Capture> {
                operation: PacketCaptureOperation::Query,
                op_data: Some(OperationData::OpQueryData(u32::MAX)),
            })
            .await
            .is_err()
    );
}

// IGNORED: RX capture records the posted buffer capacity, including unused
// bytes, instead of packet length. Reproduced unignored; no production fix.
// Test: Receive a packet smaller than its posted buffer and decode capture.
// Expected: RX capture records the six-byte packet, not buffer capacity.
#[async_test]
#[ignore = "RX capture includes unused receive-buffer capacity"]
async fn receive_capture_uses_packet_length_not_buffer_capacity(driver: DefaultDriver) {
    let (mut endpoint, control) = endpoint();
    let capture = Capture::default();
    apply(&mut endpoint, &control, start(4096, vec![capture.clone()])).await;
    let mut pool = pool_with(8192, b"packet");
    let mut queues = queues(&mut endpoint, &driver).await;
    queues[0].rx_avail(&mut pool, &[RxId(0)]);
    queues[0]
        .tx_avail(&mut pool, &[packet(8192, 6, 1)])
        .unwrap();
    assert_eq!(queues[0].rx_poll(&mut pool, &mut [RxId(99)]).unwrap(), 1);
    assert_eq!(decode(&capture).1, vec![(6, b"packet".to_vec()); 2]);
}

// Test: Truncate a binary TX snapshot inside its second discontiguous fragment.
// Expected: PCAP retains the 19-byte wire length and exact 9-byte prefix,
// while loopback delivers all three fragments intact.
#[async_test]
async fn transmit_snapshot_clips_inside_a_fragment_without_truncating_delivery(
    driver: DefaultDriver,
) {
    let (mut endpoint, control) = endpoint();
    let capture = Capture::default();
    apply(&mut endpoint, &control, start(9, vec![capture.clone()])).await;
    let payload: [u8; 19] = std::array::from_fn(|i| (i as u8).wrapping_mul(37));
    let (mut pool, segments) = three_fragment_pool_and_segments(&payload);
    let mut queues = queues(&mut endpoint, &driver).await;
    queues[0].rx_avail(&mut pool, &[RxId(0)]);
    assert_eq!(queues[0].tx_avail(&mut pool, &segments).unwrap(), (true, 3));
    assert_eq!(
        decode(&capture),
        (vec![9], vec![(19, payload[..9].to_vec())])
    );
    assert_delivered_packets(&mut *queues[0], &mut pool, 1, &payload);
    drop(queues);
    endpoint.stop().await;
}
