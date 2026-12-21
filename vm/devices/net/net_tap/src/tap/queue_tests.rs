// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral unit tests for `TapQueue` RX/TX handling over Unix socketpairs.

use super::*;
use crate::RxId;
use crate::RxMetadata;
use crate::RxOffloadSupport;
use crate::StaleOffloadRecovery;
use crate::TapQueue;
use crate::VirtioNetHdrFlags;
use futures::FutureExt;
use guestmem::GuestMemory;
use net_backend::BufferAccess;
use net_backend::Queue;
use net_backend::RxBufferSegment;
use net_backend::TxFlags;
use net_backend::TxId;
use net_backend::TxMetadata;
use net_backend::TxSegment;
use net_backend::TxSegmentType;
use pal_async::DefaultDriver;
use pal_async::async_test;
use parking_lot::Mutex;
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use zerocopy::IntoBytes;

struct Pool {
    memory: GuestMemory,
    capacity: u32,
    packets: Vec<(u32, RxMetadata, Vec<u8>)>,
}

impl Pool {
    fn new(capacity: u32) -> Self {
        Self {
            memory: GuestMemory::allocate(4096),
            capacity,
            packets: Vec::new(),
        }
    }
}

impl BufferAccess for Pool {
    fn guest_memory(&self) -> &GuestMemory {
        &self.memory
    }
    fn capacity(&self, _id: RxId) -> u32 {
        self.capacity
    }
    fn write_packet(&mut self, id: RxId, metadata: &RxMetadata, data: &[u8]) {
        self.packets.push((id.0, *metadata, data.to_vec()));
    }
    fn write_data(&mut self, _id: RxId, _data: &[u8]) {
        unreachable!("whole packet expected")
    }
    fn write_header(&mut self, _id: RxId, _metadata: &RxMetadata) {
        unreachable!("whole packet expected")
    }
    fn push_guest_addresses(&self, _id: RxId, _segments: &mut Vec<RxBufferSegment>) {
        unreachable!("copied packet path expected")
    }
}

fn queue(driver: &DefaultDriver) -> (TapQueue, UnixDatagram) {
    let (host, peer) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let tap = Tap {
        tap: File::from(OwnedFd::from(host)),
    };
    let slot = Arc::new(Mutex::new(Some(tap)));
    let recovery = Arc::new(Mutex::new(StaleOffloadRecovery::all()));
    (
        TapQueue::new(driver, slot, recovery, RxOffloadSupport::default()).unwrap(),
        peer,
    )
}

fn send(peer: &UnixDatagram, bytes: &[u8]) {
    let packet = [VirtioNetHdr::default().as_bytes(), bytes].concat();
    assert_eq!(peer.send(&packet).unwrap(), packet.len());
}

fn send_validated(peer: &UnixDatagram, bytes: &[u8]) {
    let hdr = VirtioNetHdr {
        flags: VirtioNetHdrFlags::new().with_data_valid(true),
        ..Default::default()
    };
    let wire = [hdr.as_bytes(), bytes].concat();
    assert_eq!(peer.send(&wire).unwrap(), wire.len());
}

async fn wait_ready(driver: &DefaultDriver, queue: &mut TapQueue, pool: &mut Pool) {
    let mut timer = pal_async::timer::PolledTimer::new(driver);
    futures::select! {
        _ = std::future::poll_fn(|cx| queue.poll_ready(cx, pool)).fuse() => {},
        _ = timer.sleep(std::time::Duration::from_secs(5)).fuse() => panic!("RX readiness timed out"),
    }
}

fn sample_ipv4_udp_frame() -> Vec<u8> {
    let mut frame = vec![0x81; 14 + 115];
    frame[14..34].copy_from_slice(&[
        0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0, 1, 0xc0, 0xa8, 0, 0xc7,
    ]);
    frame
}

fn segments(pool: &Pool, packet: &[u8], flags: TxFlags) -> Vec<TxSegment> {
    pool.memory.write_at(128, &packet[..17]).unwrap();
    pool.memory.write_at(1024, &packet[17..]).unwrap();
    vec![
        TxSegment {
            ty: TxSegmentType::Head(TxMetadata {
                id: TxId(19),
                segment_count: 2,
                len: packet.len() as u32,
                flags,
                l2_len: 14,
                l3_len: 20,
                ..Default::default()
            }),
            gpa: 128,
            len: 17,
        },
        TxSegment {
            ty: TxSegmentType::Tail,
            gpa: 1024,
            len: packet.len() as u32 - 17,
        },
    ]
}

fn single_segment(pool: &Pool, gpa: u64, packet: &[u8], flags: TxFlags) -> TxSegment {
    pool.memory.write_at(gpa, packet).unwrap();
    TxSegment {
        ty: TxSegmentType::Head(TxMetadata {
            id: TxId(37),
            segment_count: 1,
            len: packet.len() as u32,
            flags,
            l2_len: 14,
            l3_len: 20,
            ..Default::default()
        }),
        gpa,
        len: packet.len() as u32,
    }
}

fn fill_socketpair(queue: &mut TapQueue, marker: &[u8]) -> usize {
    let mut sent = 0;
    loop {
        match queue.tap.as_mut().unwrap().write(marker) {
            Ok(length) => {
                assert_eq!(length, marker.len());
                sent += 1;
                assert!(sent < 10000);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return sent,
            Err(error) => panic!("unexpected transport write: {error}"),
        }
    }
}

fn assert_rx_meta(meta: &RxMetadata, expected_len: usize, checksum_good: bool) {
    let checksum = if checksum_good {
        net_backend::RxChecksumState::Good
    } else {
        net_backend::RxChecksumState::Unknown
    };
    assert_eq!((meta.offset, meta.len), (0, expected_len));
    assert_eq!((meta.ip_checksum, meta.l4_checksum), (checksum, checksum));
    assert_eq!(meta.l4_protocol, net_backend::L4Protocol::Unknown);
    assert_eq!(meta.offload, net_backend::RxOffload::default());
    assert!(meta.vlan.is_none());
}

fn assert_peer_empty(peer: &UnixDatagram) {
    peer.set_nonblocking(true).unwrap();
    let mut wire = [0u8; 64];
    assert_eq!(
        peer.recv(&mut wire).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

async fn recv_one(
    driver: &DefaultDriver,
    queue: &mut TapQueue,
    pool: &mut Pool,
    expected_id: u32,
    expected_bytes: &[u8],
) {
    wait_ready(driver, queue, pool).await;
    let mut done = [RxId(99)];
    assert_eq!(queue.rx_poll(pool, &mut done).unwrap(), 1);
    assert_eq!(done[0].0, expected_id);
    let last = pool.packets.last().unwrap();
    assert_eq!(
        (last.0, last.1.len, last.2.as_slice()),
        (expected_id, expected_bytes.len(), expected_bytes)
    );
}

// Test: Reject an oversized socketpair frame, receive an exact-fit frame, then
//       drop/recreate the queue around the same descriptor.
// Expected: Only fitting packets consume RX IDs and complete with exact bytes;
//       recreated queues continue receiving packets intact.
#[async_test]
async fn rx_capacity_completion_and_queue_recreation_preserve_packets(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let mut pool = Pool::new(64);
    queue.rx_avail(&mut pool, &[RxId(7)]);
    send(&peer, &[0x91; 65]);
    send(&peer, &[0x27; 64]);
    recv_one(&driver, &mut queue, &mut pool, 7, &[0x27; 64]).await;
    assert_eq!(pool.packets.len(), 1);
    assert_eq!(queue.rx_poll(&mut pool, &mut [RxId(99)]).unwrap(), 0);
    let slot = queue.slot.clone();
    let recovery = queue.stale_offload_recovery_slot.clone();
    drop(queue);
    let mut queue = TapQueue::new(&driver, slot, recovery, RxOffloadSupport::default()).unwrap();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(queue.poll_ready(&mut cx, &mut pool).is_pending());
    queue.rx_avail(&mut pool, &[RxId(8)]);
    send(&peer, &[0x81; 31]);
    recv_one(&driver, &mut queue, &mut pool, 8, &[0x81; 31]).await;
}

// Test: Transmit fragmented packets over a Unix socketpair with and without
//       IPv4 header checksum offload.
// Expected: Each datagram has a zero vnet prefix and checksum 0xb861 only when
//       requested; both segments complete synchronously with no deferred TX.
#[async_test]
async fn tx_fragmentation_and_ipv4_checksum_match_wire_contract(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let mut pool = Pool::new(0);
    for offload in [false, true] {
        let mut frame = sample_ipv4_udp_frame();
        let flags = TxFlags::new()
            .with_is_ipv4(true)
            .with_offload_ip_header_checksum(offload);
        let input = segments(&pool, &frame, flags);
        assert_eq!(queue.tx_avail(&mut pool, &input).unwrap(), (true, 2));
        let mut wire = vec![0; 4096];
        let length = peer.recv(&mut wire).unwrap();
        if offload {
            frame[24..26].copy_from_slice(&[0xb8, 0x61]);
        }
        assert_eq!(&wire[..length], [vec![0; 12], frame].concat());
        let mut done = [TxId(99)];
        assert_eq!(queue.tx_poll(&mut pool, &mut done).unwrap(), 0);
        assert_eq!(done[0].0, 99);
    }
}

// Test: Fill a nonblocking socketpair, submit a packet, drain peer, and retry.
// Expected: The dropped submission completes synchronously with no extra
//       datagram; a subsequent packet arrives intact after draining.
#[async_test]
async fn tx_backpressure_drops_synchronously_and_recovers(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let mut pool = Pool::new(0);
    let marker = vec![0xa7; 1024];
    let sent = fill_socketpair(&mut queue, &marker);
    let frame = vec![0x39; 64];
    let input = segments(&pool, &frame, TxFlags::new());
    assert_eq!(queue.tx_avail(&mut pool, &input).unwrap(), (true, 2));
    let mut wire = vec![0; 4096];
    for _ in 0..sent {
        let length = peer.recv(&mut wire).unwrap();
        assert_eq!(&wire[..length], marker);
    }
    assert_peer_empty(&peer);
    assert_eq!(queue.tx_avail(&mut pool, &input).unwrap(), (true, 2));
    let length = peer.recv(&mut wire).unwrap();
    assert_eq!(&wire[..length], [vec![0; 12], frame].concat());
}

// Test: Batch a fragmented checksum-offloaded packet and a plain packet over
//       a Unix socketpair.
// Expected: Two datagrams preserve boundaries and independent offload flags;
//       all three segments complete synchronously with no extra completion.
#[async_test]
async fn tx_batch_preserves_packet_boundaries_and_per_packet_offload_flags(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let mut pool = Pool::new(0);
    let mut frame = sample_ipv4_udp_frame();
    let offload = TxFlags::new()
        .with_is_ipv4(true)
        .with_offload_ip_header_checksum(true);
    let mut input = segments(&pool, &frame, offload);
    let mut plain = frame.clone();
    plain[0] = 0x27;
    input.push(single_segment(
        &pool,
        2048,
        &plain,
        TxFlags::new().with_is_ipv4(true),
    ));
    assert_eq!(queue.tx_avail(&mut pool, &input).unwrap(), (true, 3));
    frame[24..26].copy_from_slice(&[0xb8, 0x61]);
    let mut wire = vec![0; 4096];
    for expected in [frame, plain] {
        let length = peer.recv(&mut wire).unwrap();
        assert_eq!(&wire[..length], [vec![0; 12], expected].concat());
    }
    assert_peer_empty(&peer);
    let mut done = [TxId(99)];
    assert_eq!(queue.tx_poll(&mut pool, &mut done).unwrap(), 0);
    assert_eq!(done[0].0, 99);
}

// Test: Receive three distinct frames and drain via empty and short slices.
// Expected: Completions preserve FIFO order, sentinels, bytes, and per-packet
//       checksum metadata.
#[async_test]
async fn rx_partial_completions_preserve_order_and_metadata(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let mut pool = Pool::new(64);
    queue.rx_avail(&mut pool, &[RxId(17), RxId(3), RxId(99)]);
    let frames = [vec![0x27; 31], vec![0x81; 64], vec![0x39; 60]];
    send(&peer, &frames[0]);
    send_validated(&peer, &frames[1]);
    send(&peer, &frames[2]);
    wait_ready(&driver, &mut queue, &mut pool).await;
    assert_eq!(queue.rx_poll(&mut pool, &mut []).unwrap(), 0);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(queue.poll_ready(&mut cx, &mut pool).is_ready());
    let mut first = [RxId(42)];
    assert_eq!(queue.rx_poll(&mut pool, &mut first).unwrap(), 1);
    assert_eq!(first[0].0, 17);
    let mut rest = [RxId(42); 3];
    assert_eq!(queue.rx_poll(&mut pool, &mut rest[..2]).unwrap(), 2);
    assert_eq!(rest.map(|id| id.0), [3, 99, 42]);
    assert_eq!(queue.rx_poll(&mut pool, &mut rest).unwrap(), 0);
    for (i, ((id, meta, data), exp)) in pool.packets.iter().zip(&frames).enumerate() {
        assert_eq!((*id, data), ([17, 3, 99][i], exp));
        assert_rx_meta(meta, exp.len(), i == 1);
    }
}

// Test: Cancel an empty RX readiness wait, reuse an RX ID, and run alongside
//       an independent peer queue.
// Expected: Posted IDs survive cancellation, ID reuse completes cleanly, and
//       the peer queue receives its own packet in isolation.
#[async_test]
async fn rx_cancelled_wait_and_id_reuse_isolate_peer_queue(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let (mut other, other_peer) = self::queue(&driver);
    let (mut pool, mut other_pool) = (Pool::new(64), Pool::new(64));
    queue.rx_avail(&mut pool, &[RxId(17)]);
    other.rx_avail(&mut other_pool, &[RxId(8)]);
    let ready = std::future::poll_fn(|cx| queue.poll_ready(cx, &mut pool)).now_or_never();
    assert!(ready.is_none());
    let (first_frame, reused, other_frame) = (vec![0x27; 31], vec![0x91; 59], vec![0xa7; 47]);
    send(&other_peer, &other_frame);
    send(&peer, &first_frame);
    recv_one(&driver, &mut queue, &mut pool, 17, &first_frame).await;
    assert!(other_pool.packets.is_empty());
    queue.rx_avail(&mut pool, &[RxId(17)]);
    send(&peer, &reused);
    recv_one(&driver, &mut queue, &mut pool, 17, &reused).await;
    recv_one(&driver, &mut other, &mut other_pool, 8, &other_frame).await;
}

// Test: Submit a packet with an out-of-RAM tail followed by a valid packet,
//       then retry while another queue has a datagram awaiting its peer.
// Expected: GuestMemoryError emits no datagrams or deferred completions; later
//       TX and the peer queue deliver their exact datagrams intact.
#[async_test]
async fn tx_guest_memory_error_preserves_wire_and_allows_retry(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let (mut other, other_peer) = self::queue(&driver);
    let (mut pool, mut other_pool) = (Pool::new(0), Pool::new(0));
    let (frame, other_frame) = (vec![0x39; 64], vec![0x81; 60]);
    let mut invalid = segments(&pool, &frame, TxFlags::new());
    invalid[1].gpa = 4090;
    invalid.push(single_segment(&pool, 2048, &frame, TxFlags::new()));
    let other_segs = segments(&other_pool, &other_frame, TxFlags::new());
    assert_eq!(
        other.tx_avail(&mut other_pool, &other_segs).unwrap(),
        (true, 2)
    );
    let error = queue.tx_avail(&mut pool, &invalid).unwrap_err();
    assert!(error.downcast_ref::<guestmem::GuestMemoryError>().is_some());
    assert_peer_empty(&peer);
    let mut done = [TxId(99)];
    assert_eq!(queue.tx_poll(&mut pool, &mut done).unwrap(), 0);
    assert_eq!(done[0].0, 99);
    let valid = segments(&pool, &frame, TxFlags::new());
    assert_eq!(queue.tx_avail(&mut pool, &valid).unwrap(), (true, 2));
    let mut wire = vec![0; 4096];
    let len = peer.recv(&mut wire).unwrap();
    assert_eq!(&wire[..len], [vec![0; 12], frame].concat());
    assert_peer_empty(&peer);
    let len = other_peer.recv(&mut wire).unwrap();
    assert_eq!(&wire[..len], [vec![0; 12], other_frame].concat());
}
