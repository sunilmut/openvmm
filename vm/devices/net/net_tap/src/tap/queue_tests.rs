// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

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
use test_with_tracing::test;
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

async fn wait_ready(driver: &DefaultDriver, queue: &mut TapQueue, pool: &mut Pool) {
    let mut timer = pal_async::timer::PolledTimer::new(driver);
    futures::select! {
        _ = std::future::poll_fn(|cx| queue.poll_ready(cx, pool)).fuse() => {},
        _ = timer.sleep(std::time::Duration::from_secs(5)).fuse() => panic!("RX readiness timed out"),
    }
}

// Test: Reject an oversized socketpair frame, receive an exact-fit frame, then
//       drop/recreate the queue around the same descriptor.
// Expected: Only fitting packets consume RX IDs and complete with exact bytes;
//       queue recreation preserves usable transport. No TAP ioctls are simulated.
#[async_test]
async fn rx_capacity_completion_and_queue_recreation_preserve_packets(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let mut pool = Pool::new(64);
    queue.rx_avail(&mut pool, &[RxId(7)]);
    send(&peer, &[0x91; 65]);
    send(&peer, &[0x27; 64]);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    wait_ready(&driver, &mut queue, &mut pool).await;
    let mut done = [RxId(99)];
    assert_eq!(queue.rx_poll(&mut pool, &mut done).unwrap(), 1);
    assert_eq!(done[0].0, 7);
    assert_eq!(pool.packets.len(), 1);
    assert_eq!(pool.packets[0].0, 7);
    assert_eq!(pool.packets[0].1.len, 64);
    assert_eq!(pool.packets[0].2, vec![0x27; 64]);
    assert_eq!(queue.rx_poll(&mut pool, &mut done).unwrap(), 0);
    let slot = queue.slot.clone();
    let recovery = queue.stale_offload_recovery_slot.clone();
    drop(queue);
    let mut queue = TapQueue::new(&driver, slot, recovery, RxOffloadSupport::default()).unwrap();
    assert!(queue.poll_ready(&mut cx, &mut pool).is_pending());
    queue.rx_avail(&mut pool, &[RxId(8)]);
    send(&peer, &[0x81; 31]);
    wait_ready(&driver, &mut queue, &mut pool).await;
    assert_eq!(queue.rx_poll(&mut pool, &mut done).unwrap(), 1);
    assert_eq!(done[0].0, 8);
    assert_eq!(pool.packets[1].2, vec![0x81; 31]);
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

// Test: Transmit fragmented packets over a Unix socketpair with and without
//       IPv4 header checksum offload.
// Expected: One exact datagram has a zero vnet prefix and checksum b861 only
//       when requested; both segments complete synchronously, without deferred TX.
#[async_test]
async fn tx_fragmentation_and_ipv4_checksum_match_wire_contract(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let mut pool = Pool::new(0);
    for offload in [false, true] {
        let mut frame = vec![0x81; 14 + 115];
        frame[14..34].copy_from_slice(&[
            0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0, 1, 0xc0, 0xa8, 0,
            0xc7,
        ]);
        let input = segments(
            &pool,
            &frame,
            TxFlags::new()
                .with_is_ipv4(true)
                .with_offload_ip_header_checksum(offload),
        );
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

// Test: Fill a nonblocking socketpair, submit a packet, drain the peer, and retry.
// Expected: The dropped submission completes synchronously with no extra
//       datagram; a subsequent packet is delivered intact.
#[async_test]
async fn tx_backpressure_drops_synchronously_and_recovers(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let mut pool = Pool::new(0);
    let marker = vec![0xa7; 1024];
    let mut sent = 0;
    loop {
        match queue.tap.as_mut().unwrap().write(&marker) {
            Ok(length) => {
                assert_eq!(length, marker.len());
                sent += 1;
                assert!(sent < 10000);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("unexpected transport write: {error}"),
        }
    }
    let frame = vec![0x39; 64];
    let input = segments(&pool, &frame, TxFlags::new());
    assert_eq!(queue.tx_avail(&mut pool, &input).unwrap(), (true, 2));
    let mut wire = vec![0; 4096];
    for _ in 0..sent {
        let length = peer.recv(&mut wire).unwrap();
        assert_eq!(&wire[..length], marker);
    }
    peer.set_nonblocking(true).unwrap();
    assert_eq!(
        peer.recv(&mut wire).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(queue.tx_avail(&mut pool, &input).unwrap(), (true, 2));
    let length = peer.recv(&mut wire).unwrap();
    assert_eq!(&wire[..length], [vec![0; 12], frame].concat());
}

// Test: Batch a fragmented checksum-offloaded packet and a single-segment plain
//       packet over a Unix socketpair.
// Expected: Two exact datagrams preserve packet boundaries and separate flags;
//       all three segments complete synchronously with no extra completion.
#[async_test]
async fn tx_batch_preserves_packet_boundaries_and_per_packet_offload_flags(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let mut pool = Pool::new(0);
    let mut frame = vec![0x81; 14 + 115];
    frame[14..34].copy_from_slice(&[
        0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0, 1, 0xc0, 0xa8, 0, 0xc7,
    ]);
    let mut input = segments(
        &pool,
        &frame,
        TxFlags::new()
            .with_is_ipv4(true)
            .with_offload_ip_header_checksum(true),
    );
    let mut plain = frame.clone();
    plain[0] = 0x27;
    pool.memory.write_at(2048, &plain).unwrap();
    input.push(TxSegment {
        ty: TxSegmentType::Head(TxMetadata {
            id: TxId(37),
            segment_count: 1,
            len: plain.len() as u32,
            flags: TxFlags::new().with_is_ipv4(true),
            l2_len: 14,
            l3_len: 20,
            ..Default::default()
        }),
        gpa: 2048,
        len: plain.len() as u32,
    });
    assert_eq!(queue.tx_avail(&mut pool, &input).unwrap(), (true, 3));
    frame[24..26].copy_from_slice(&[0xb8, 0x61]);
    let mut wire = vec![0; 4096];
    for expected in [frame, plain] {
        let length = peer.recv(&mut wire).unwrap();
        assert_eq!(&wire[..length], [vec![0; 12], expected].concat());
    }
    peer.set_nonblocking(true).unwrap();
    assert_eq!(
        peer.recv(&mut wire).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let mut done = [TxId(99)];
    assert_eq!(queue.tx_poll(&mut pool, &mut done).unwrap(), 0);
    assert_eq!(done[0].0, 99);
}

// Test: Cancel an empty RX readiness wait, receive three distinct frames, drain
//       completions through empty/short slices, and reuse an ID beside a peer.
// Expected: Posted IDs survive cancellation and complete once in FIFO order;
//       bytes/metadata and completion sentinels are intact, and the peer is isolated.
#[async_test]
async fn rx_partial_completions_survive_cancelled_wait_and_preserve_peer(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let (mut other, other_peer) = self::queue(&driver);
    let mut pool = Pool::new(64);
    let mut other_pool = Pool::new(64);
    queue.rx_avail(&mut pool, &[RxId(17), RxId(3), RxId(99)]);
    other.rx_avail(&mut other_pool, &[RxId(8)]);
    assert!(
        std::future::poll_fn(|cx| queue.poll_ready(cx, &mut pool))
            .now_or_never()
            .is_none()
    );

    let frames = [vec![0x27; 31], vec![0x81; 64], vec![0x39; 60]];
    let other_frame = vec![0xa7; 47];
    send(&other_peer, &other_frame);
    send(&peer, &frames[0]);
    let validated = VirtioNetHdr {
        flags: VirtioNetHdrFlags::new().with_data_valid(true),
        ..Default::default()
    };
    let wire = [validated.as_bytes(), frames[1].as_slice()].concat();
    assert_eq!(peer.send(&wire).unwrap(), wire.len());
    send(&peer, &frames[2]);
    wait_ready(&driver, &mut queue, &mut pool).await;
    assert_eq!(queue.rx_poll(&mut pool, &mut []).unwrap(), 0);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(queue.poll_ready(&mut cx, &mut pool).is_ready());
    let mut first = [RxId(42)];
    assert_eq!(queue.rx_poll(&mut pool, &mut first).unwrap(), 1);
    assert_eq!(first[0].0, 17);
    let mut rest = [RxId(42), RxId(42), RxId(42)];
    assert_eq!(queue.rx_poll(&mut pool, &mut rest[..2]).unwrap(), 2);
    assert_eq!(rest.map(|id| id.0), [3, 99, 42]);
    assert_eq!(queue.rx_poll(&mut pool, &mut rest).unwrap(), 0);
    assert_eq!(rest.map(|id| id.0), [3, 99, 42]);
    assert_eq!(pool.packets.len(), 3);
    for (index, ((id, meta, data), expected)) in pool.packets.iter().zip(&frames).enumerate() {
        assert_eq!(*id, [17, 3, 99][index]);
        assert_eq!(data, expected);
        assert_eq!(meta.offset, 0);
        assert_eq!(meta.len, expected.len());
        let checksum = if index == 1 {
            net_backend::RxChecksumState::Good
        } else {
            net_backend::RxChecksumState::Unknown
        };
        assert_eq!(meta.ip_checksum, checksum);
        assert_eq!(meta.l4_checksum, checksum);
        assert_eq!(meta.l4_protocol, net_backend::L4Protocol::Unknown);
        assert_eq!(meta.offload, net_backend::RxOffload::default());
        assert!(meta.vlan.is_none());
    }
    assert!(other_pool.packets.is_empty());
    queue.rx_avail(&mut pool, &[RxId(17)]);
    let reused = vec![0x91; 59];
    send(&peer, &reused);
    wait_ready(&driver, &mut queue, &mut pool).await;
    assert_eq!(queue.rx_poll(&mut pool, &mut first).unwrap(), 1);
    assert_eq!(first[0].0, 17);
    assert_eq!(pool.packets.len(), 4);
    assert_eq!(pool.packets[3].2, reused);
    wait_ready(&driver, &mut other, &mut other_pool).await;
    assert_eq!(other.rx_poll(&mut other_pool, &mut first).unwrap(), 1);
    assert_eq!(first[0].0, 8);
    assert_eq!(other_pool.packets.len(), 1);
    assert_eq!(other_pool.packets[0].2, other_frame);
}

// Test: Submit a packet with an out-of-RAM tail followed by a valid packet, then
//       retry valid data while another queue has a datagram awaiting its peer.
// Expected: A typed guest-memory error emits neither partial nor following
//       packets or deferred completions; later TX and the independent peer survive.
#[async_test]
async fn tx_guest_memory_error_preserves_wire_and_allows_retry(driver: DefaultDriver) {
    let (mut queue, peer) = queue(&driver);
    let (mut other, other_peer) = self::queue(&driver);
    let mut pool = Pool::new(0);
    let mut other_pool = Pool::new(0);
    let frame = vec![0x39; 64];
    let mut invalid = segments(&pool, &frame, TxFlags::new());
    invalid[1].gpa = 4090;
    pool.memory.write_at(2048, &frame).unwrap();
    invalid.push(TxSegment {
        ty: TxSegmentType::Head(TxMetadata {
            id: TxId(37),
            segment_count: 1,
            len: frame.len() as u32,
            ..Default::default()
        }),
        gpa: 2048,
        len: frame.len() as u32,
    });
    let other_frame = vec![0x81; 60];
    let other_segments = segments(&other_pool, &other_frame, TxFlags::new());
    assert_eq!(
        other.tx_avail(&mut other_pool, &other_segments).unwrap(),
        (true, 2)
    );
    let error = queue.tx_avail(&mut pool, &invalid).unwrap_err();
    assert!(error.downcast_ref::<guestmem::GuestMemoryError>().is_some());
    peer.set_nonblocking(true).unwrap();
    let mut wire = vec![0; 4096];
    assert_eq!(
        peer.recv(&mut wire).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let mut done = [TxId(99)];
    assert_eq!(queue.tx_poll(&mut pool, &mut done).unwrap(), 0);
    assert_eq!(done[0].0, 99);
    let valid = segments(&pool, &frame, TxFlags::new());
    assert_eq!(queue.tx_avail(&mut pool, &valid).unwrap(), (true, 2));
    let length = peer.recv(&mut wire).unwrap();
    assert_eq!(&wire[..length], [vec![0; 12], frame].concat());
    assert_eq!(
        peer.recv(&mut wire).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let length = other_peer.recv(&mut wire).unwrap();
    assert_eq!(&wire[..length], [vec![0; 12], other_frame].concat());
}
