// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for VMBus async pipes and packet queues.

use crate::async_dgram::AsyncRecvExt;
use crate::async_dgram::AsyncSendExt;
use crate::pipe::BytePipe;
use crate::pipe::MessagePipe;
use crate::pipe::connected_byte_pipes;
use crate::pipe::connected_message_pipes;
use crate::pipe::connected_raw_message_pipes;
use crate::queue::ExternalDataError;
use crate::queue::IncomingPacket;
use crate::queue::OutgoingPacket;
use crate::queue::Queue;
use crate::queue::TryReadError;
use crate::queue::WriteHalf;
use crate::queue::connected_queues;
use futures::AsyncReadExt;
use futures::AsyncWriteExt;
use guestmem::AccessError;
use guestmem::MemoryRead;
use guestmem::ranges::PagedRange;
use pal_async::async_test;
use std::future::Future;
use std::io::ErrorKind;
use std::io::IoSlice;
use std::io::IoSliceMut;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Wake;
use std::task::Waker;
use vmbus_channel::connected_async_channels;
use vmbus_ring::FlatRingMem;
use vmbus_ring::OutgoingPacketType;
use vmbus_ring::PacketSize;
use vmbus_ring::PipeHeader;
use vmbus_ring::TransferPageRange;
use vmbus_ring::gparange::MultiPagedRangeBuf;
use zerocopy::IntoBytes;

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl WakeCount {
    fn new_waker() -> (Arc<Self>, Waker) {
        let count = Arc::new(Self::default());
        let waker = Waker::from(count.clone());
        (count, waker)
    }

    fn get(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

async fn assert_message_pipe_wire_err(
    typ: OutgoingPacketType<'_>,
    packet_type: u32,
    len: u32,
    expected: &str,
) {
    let (host, peer) = connected_async_channels(4096);
    let mut host = MessagePipe::new(host).unwrap();
    let mut peer = Queue::new(peer).unwrap();
    write_pipe_header(&mut peer, typ, PipeHeader { packet_type, len }).await;
    let err = host.recv(&mut [0; 16]).await.unwrap_err();
    assert!(err.to_string().contains(expected), "{err}");
}

async fn assert_byte_pipe_wire_err(
    typ: OutgoingPacketType<'_>,
    packet_type: u32,
    len: u32,
    expected: &str,
) {
    let (host, peer) = connected_async_channels(4096);
    let mut host = BytePipe::new(host).unwrap();
    let mut peer = Queue::new(peer).unwrap();
    write_pipe_header(&mut peer, typ, PipeHeader { packet_type, len }).await;
    let err = host.read(&mut [0; 16]).await.unwrap_err();
    assert!(err.to_string().contains(expected), "{err}");
}

async fn read_u64_batch(queue: &mut Queue<FlatRingMem>) -> Vec<(Option<u64>, u64)> {
    let mut reader = queue.split().0;
    let mut batch = reader.read_batch().await.unwrap();
    batch
        .packets()
        .map(|pkt| match pkt.unwrap() {
            IncomingPacket::Data(d) => {
                (d.transaction_id(), d.reader().read_plain::<u64>().unwrap())
            }
            _ => panic!("expected data"),
        })
        .collect()
}

fn peek_and_revert_u64(queue: &mut Queue<FlatRingMem>) -> (Option<u64>, u64) {
    let mut reader = queue.split().0;
    let mut peek = reader.try_read().unwrap();
    let IncomingPacket::Data(data) = peek.as_ref() else {
        panic!("expected data");
    };
    let result = (data.transaction_id(), data.reader().read_plain().unwrap());
    peek.revert();
    result
}

fn inband_packet<'a>(id: u64, payload: &'a [&'a [u8]]) -> OutgoingPacket<'a, 'a> {
    OutgoingPacket {
        transaction_id: id,
        packet_type: OutgoingPacketType::InBandWithCompletion,
        payload,
    }
}

async fn write_pipe_header(
    peer: &mut Queue<FlatRingMem>,
    packet_type: OutgoingPacketType<'_>,
    header: PipeHeader,
) {
    peer.split()
        .1
        .write(OutgoingPacket {
            transaction_id: 7,
            packet_type,
            payload: &[header.as_bytes()],
        })
        .await
        .unwrap();
}

async fn write_inband(writer: &mut WriteHalf<'_, FlatRingMem>, id: u64, payload: &[u8]) {
    writer
        .write(OutgoingPacket {
            transaction_id: id,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &[payload],
        })
        .await
        .unwrap();
}

async fn read_data_bytes<const N: usize>(queue: &mut Queue<FlatRingMem>) -> (Option<u64>, [u8; N]) {
    let mut reader = queue.split().0;
    let packet = reader.read().await.unwrap();
    let IncomingPacket::Data(data) = &*packet else {
        panic!("expected data packet");
    };
    let mut bytes = [0; N];
    data.reader().read(&mut bytes).unwrap();
    (data.transaction_id(), bytes)
}

// Test: Exchange vectored datagrams through borrowed read and write halves.
// Expected: Fragments coalesce into one message, short exact receives fail
// with InvalidData, and the next complete message remains readable.
#[async_test]
async fn vectored_messages_preserve_boundaries_and_exact_receive_errors() {
    let (mut host, mut guest) = connected_message_pipes(4096);
    let (mut reader, _) = host.split();
    let (_, mut writer) = guest.split();
    let mut w = &mut writer;
    let mut r = &mut reader;
    w.send_vectored(&[IoSlice::new(b"abc"), IoSlice::new(b"def")])
        .await
        .unwrap();
    let (mut first, mut rest) = ([0; 2], [0; 6]);
    let bufs = &mut [IoSliceMut::new(&mut first), IoSliceMut::new(&mut rest)];
    assert_eq!(r.recv_vectored(bufs).await.unwrap(), 6);
    assert_eq!((&first, &rest), (b"ab", b"cdef\0\0"));
    AsyncSendExt::send(&mut w, b"hi").await.unwrap();
    let err = AsyncRecvExt::recv_exact(&mut r, &mut [0; 3])
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    w.send(b"next").await.unwrap();
    let mut next = [0; 4];
    r.recv_exact(&mut next).await.unwrap();
    assert_eq!(&next, b"next");
}

// Test: Fill a message ring and wait for space and empty notifications.
// Expected: Nonblocking sends return WouldBlock while full, and readiness
// resumes once the peer consumes the queued datagram.
#[async_test]
async fn message_backpressure_and_empty_notifications_follow_peer_reads() {
    let (mut host, mut guest) = connected_message_pipes(4096);
    host.wait_write_ready(4000).await.unwrap();
    let slices = [IoSlice::new(&[0x5a; 2000]), IoSlice::new(&[0x5a; 2000])];
    host.try_send_vectored(&slices).unwrap();
    assert_eq!(
        host.try_send(&[1; 100]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    let (_, mut writer) = host.split();
    let mut empty = Box::pin(writer.wait_empty());
    assert!(futures::poll!(&mut empty).is_pending());
    let mut bytes = [0; 4000];
    guest.recv_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, [0x5a; 4000]);
    empty.await.unwrap();
    writer.wait_ready(4).await.unwrap();
    writer.try_send(b"tail").unwrap();
    guest.recv_exact(&mut bytes[..4]).await.unwrap();
    assert_eq!(&bytes[..4], b"tail");
}

// Test: Send raw datagrams and verify eight-byte padding on receive.
// Expected: Short raw payloads are zero-padded to 8 bytes and aligned
// payloads arrive unmodified.
#[async_test]
async fn raw_message_pipe_pads_short_payloads() {
    let (mut host, mut guest) = connected_raw_message_pipes(4096);
    host.wait_write_ready(3).await.unwrap();
    host.try_send(b"abc").unwrap();
    let mut padded = [0xff; 8];
    guest.recv_exact(&mut padded).await.unwrap();
    assert_eq!(&padded, b"abc\0\0\0\0\0");
    host.send(b"12345678").await.unwrap();
    guest.recv_exact(&mut padded).await.unwrap();
    assert_eq!(&padded, b"12345678");
}

// Test: Send an oversized message and receive a valid message into a short buf.
// Expected: Both fail with packet-too-large errors without consuming or
// publishing a partial message, so retrying with a full buffer succeeds.
#[async_test]
async fn message_size_errors_preserve_queued_datagram() {
    let (mut host, mut guest) = connected_message_pipes(4096);
    let err = host.send(&[0; 4096]).await.unwrap_err();
    assert!(err.to_string().contains("packet is too large"), "{err}");
    host.try_send(b"retain").unwrap();
    let err = guest.recv(&mut [0; 2]).await.unwrap_err();
    assert!(err.to_string().contains("packet is too large"), "{err}");
    let mut bytes = [0; 6];
    guest.recv_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"retain");
}

// Test: Read a byte stream in pieces, close its write half, and continue.
// Expected: Partial packets reassemble accurately, EOF stays sticky on later
// reads, and the reverse direction remains open.
#[async_test]
async fn split_byte_stream_preserves_partial_reads_and_eof() {
    let (mut host, mut guest) = connected_byte_pipes(4096);
    let (mut reader, mut reverse_writer) = BytePipe::split(&mut host);
    let (mut reverse_reader, mut writer) = BytePipe::split(&mut guest);
    writer.write_all(b"abcdefgh").await.unwrap();
    writer.flush().await.unwrap();
    writer.close().await.unwrap();
    let mut first = [0; 3];
    reader.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"abc");
    let mut remaining = Vec::new();
    reader.read_to_end(&mut remaining).await.unwrap();
    assert_eq!(&remaining, b"defgh");
    assert_eq!(reader.read(&mut [0; 1]).await.unwrap(), 0);
    reverse_writer.write_all(b"ok").await.unwrap();
    reverse_writer.close().await.unwrap();
    let mut reverse = Vec::new();
    reverse_reader.read_to_end(&mut reverse).await.unwrap();
    assert_eq!(&reverse, b"ok");
}

// Test: Send invalid pipe types, truncated payloads, and non-data packets to a
// message pipe reader.
// Expected: Each malformed wire packet returns its specific protocol error.
#[async_test]
async fn message_pipe_rejects_malformed_wire_packets() {
    let inband = OutgoingPacketType::InBandNoCompletion;
    assert_message_pipe_wire_err(inband, 99, 1, "invalid pipe packet type").await;
    assert_message_pipe_wire_err(inband, 1, 12, "memory access error").await;
    let cpl = OutgoingPacketType::Completion;
    assert_message_pipe_wire_err(cpl, 1, 1, "unexpected ring packet type").await;
}

// Test: Send invalid pipe types, truncated payloads, bad partial offsets, and
// non-data ring packets to a byte pipe reader.
// Expected: Each malformed packet returns its specific protocol error.
#[async_test]
async fn byte_pipe_rejects_malformed_wire_packets() {
    let inband = OutgoingPacketType::InBandNoCompletion;
    assert_byte_pipe_wire_err(inband, 99, 1, "invalid pipe packet type").await;
    assert_byte_pipe_wire_err(inband, 1, 16, "memory access error").await;
    let partial = vmbus_ring::PIPE_PACKET_TYPE_PARTIAL;
    assert_byte_pipe_wire_err(inband, partial, (2 << 16) | 2, "partial packet offset").await;
    let cpl = OutgoingPacketType::Completion;
    assert_byte_pipe_wire_err(cpl, 1, 1, "unexpected ring packet type").await;
}

// Test: Close byte streams normally and after a blocked writer loses its peer.
// Expected: Normal close publishes EOF; after disconnect, writes return
// ConnectionReset while close still succeeds cleanly.
#[async_test]
async fn byte_close_handles_normal_and_disconnected_peers() {
    let (mut host, mut guest) = connected_byte_pipes(4096);
    assert_eq!(host.write(&[]).await.unwrap(), 0);
    host.write_all(b"done").await.unwrap();
    host.flush().await.unwrap();
    host.close().await.unwrap();
    let mut bytes = Vec::new();
    guest.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"done");

    let (mut host, guest) = connected_byte_pipes(4096);
    let mut write = host.write_all(&[0; 8192]);
    assert!(futures::poll!(&mut write).is_pending());
    drop(write);
    drop(guest);
    assert_eq!(
        host.write(&[1; 2048]).await.unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    host.close().await.unwrap();
}

// Test: Batch aligned writes, peek and revert the first packet, then read all.
// Expected: Reverting preserves packet order, IDs, and payloads for batch read.
#[async_test]
async fn queue_batches_and_reverted_peek_preserve_packet_order() {
    let (mut host, mut guest) = connected_queues(4096);
    let (reader, mut writer) = host.split();
    assert!(reader.supports_pending_send_size());
    {
        let mut batch = writer.batched();
        assert!(batch.can_write(PacketSize::in_band(8)).unwrap());
        let with_cpl = OutgoingPacketType::InBandWithCompletion;
        let no_cpl = OutgoingPacketType::InBandNoCompletion;
        batch
            .try_write_aligned(41, with_cpl, &[0x1122334455667788])
            .unwrap();
        batch.try_write_aligned(0, no_cpl, &[9]).unwrap();
    }
    assert_eq!(
        peek_and_revert_u64(&mut guest),
        (Some(41), 0x1122334455667788)
    );
    assert_eq!(
        read_u64_batch(&mut guest).await,
        [(Some(41), 0x1122334455667788), (None, 9)]
    );
}

// Test: Send a completion packet back over a queue and read its payload.
// Expected: Transaction ID and completion payload bytes round-trip intact.
#[async_test]
async fn queue_completion_packet_roundtrips_id_and_payload() {
    let (mut host, mut guest) = connected_queues(4096);
    guest
        .split()
        .1
        .write(OutgoingPacket {
            transaction_id: 41,
            packet_type: OutgoingPacketType::Completion,
            payload: &[b"complete"],
        })
        .await
        .unwrap();
    let mut reader = host.split().0;
    let completion = reader.read().await.unwrap();
    let IncomingPacket::Completion(completion) = &*completion else {
        panic!("expected completion");
    };
    assert_eq!(completion.transaction_id(), 41);
    let mut bytes = [0; 8];
    completion.reader().read(&mut bytes).unwrap();
    assert_eq!(&bytes, b"complete");
}

// Test: Read transfer-page descriptors with the wrong API or out-of-bounds buf.
// Expected: External range reads return WrongExternalDataType and out-of-bounds
// transfer reads return AccessError::OutOfRange.
#[async_test]
async fn queue_transfer_descriptor_rejects_wrong_api_and_oob_range() {
    let (mut host, mut guest) = connected_queues(4096);
    let range = [TransferPageRange {
        byte_count: 16,
        byte_offset: 4090,
    }];
    let pkt = OutgoingPacket {
        transaction_id: 0,
        packet_type: OutgoingPacketType::TransferPages(13, &range),
        payload: &[],
    };
    host.split().1.write(pkt).await.unwrap();
    let mut read = guest.split().0;
    let packet = read.try_read().unwrap();
    let IncomingPacket::Data(data) = &*packet else {
        panic!("expected data")
    };
    assert_eq!(data.transfer_buffer_id(), Some(13));
    let mut ranges = MultiPagedRangeBuf::new();
    let err = data.read_external_ranges(&mut ranges);
    assert!(matches!(err, Err(ExternalDataError::WrongExternalDataType)));
    let buf = PagedRange::new(0, 4096, &[1]).unwrap();
    assert!(matches!(
        data.read_transfer_ranges(buf, &mut ranges),
        Err(AccessError::OutOfRange(..))
    ));
}

// Test: Query external and transfer ranges on a plain in-band data packet.
// Expected: Both queries succeed and yield zero ranges.
#[async_test]
async fn queue_inband_packet_has_empty_external_and_transfer_ranges() {
    let (mut host, mut guest) = connected_queues(4096);
    host.split()
        .1
        .write(OutgoingPacket {
            transaction_id: 0,
            packet_type: OutgoingPacketType::InBandNoCompletion,
            payload: &[b"payload!"],
        })
        .await
        .unwrap();
    let mut read = guest.split().0;
    let packet = read.try_read().unwrap();
    let IncomingPacket::Data(data) = &*packet else {
        panic!("expected data");
    };
    let mut ranges = MultiPagedRangeBuf::new();
    assert_eq!(
        (data.transfer_buffer_id(), data.external_range_count()),
        (None, 0)
    );
    data.read_external_ranges(&mut ranges).unwrap();
    let buf = PagedRange::new(0, 4096, &[1]).unwrap();
    data.read_transfer_ranges(buf, &mut ranges).unwrap();
    assert_eq!(ranges.iter().count(), 0);
}

// Test: Wait on an empty queue, then disconnect its peer.
// Expected: Pending reads fail with the public closed-channel classification.
#[async_test]
async fn queue_read_reports_peer_closure() {
    let (mut host, guest) = connected_queues(4096);
    let mut reader = host.split().0;
    let mut read = reader.read();
    assert!(futures::poll!(&mut read).is_pending());
    drop(guest);
    let error = match read.await {
        Err(error) => error,
        Ok(_) => panic!("closed queue returned data"),
    };
    assert!(error.is_closed_error());
    assert!(error.to_string().contains("closed"));
}

// Test: Cancel a datagram send blocked by a nearly full ring, then send again.
// Expected: Only committed messages arrive, and a replacement sends normally.
#[async_test]
async fn cancelled_blocked_datagram_does_not_publish_or_block_reuse() {
    let (mut host, mut guest) = connected_message_pipes(4096);
    host.send(&[0x55; 4000]).await.unwrap();
    {
        let cancelled = [0x99; 4000];
        let mut send = host.send(&cancelled);
        assert!(futures::poll!(&mut send).is_pending());
    }
    let mut received = [0; 4000];
    guest.recv_exact(&mut received).await.unwrap();
    assert_eq!(received, [0x55; 4000]);

    // The replacement also crosses the ring end after the initial large packet.
    host.send(&[0x33; 100]).await.unwrap();
    let mut replacement = [0; 100];
    guest.recv_exact(&mut replacement).await.unwrap();
    assert_eq!(replacement, [0x33; 100]);
    assert!(futures::poll!(guest.recv(&mut [0; 1])).is_pending());
    host.split().1.wait_empty().await.unwrap();
}

// Test: Poll split message halves with distinct wakers while send is blocked.
// Expected: Peer drain wakes the write waker, peer send wakes the read waker,
// and both directions complete intact afterward.
#[async_test]
async fn split_message_halves_wake_on_peer_progress() {
    let (mut host, mut guest) = connected_message_pipes(4096);
    host.send(&[0x51; 4000]).await.unwrap();
    let (mut reader, mut writer) = host.split();
    let (r_wakes, r_waker) = WakeCount::new_waker();
    let (w_wakes, w_waker) = WakeCount::new_waker();
    let (mut r_cx, mut w_cx) = (Context::from_waker(&r_waker), Context::from_waker(&w_waker));
    let mut received = [0; 8];
    let mut read = Box::pin(reader.recv_exact(&mut received));
    let mut send = Box::pin(writer.send(&[0xa3; 4000]));
    assert!(send.as_mut().poll(&mut w_cx).is_pending());
    assert!(read.as_mut().poll(&mut r_cx).is_pending());

    let mut payload = [0; 4000];
    guest.recv_exact(&mut payload).await.unwrap();
    assert_eq!(payload, [0x51; 4000]);
    assert!(r_wakes.get() > 0 && w_wakes.get() > 0);
    send.await.unwrap();
    assert!(read.as_mut().poll(&mut r_cx).is_pending());
    let before = r_wakes.get();
    guest.send(b"response").await.unwrap();
    assert!(r_wakes.get() > before);
    read.await.unwrap();
    assert_eq!(&received, b"response");
    guest.recv_exact(&mut payload).await.unwrap();
    assert_eq!(payload, [0xa3; 4000]);
}

fn read_next_batch_data<const N: usize>(
    batch: &mut crate::queue::ReadBatch<'_, FlatRingMem>,
) -> (Option<u64>, [u8; N]) {
    let IncomingPacket::Data(data) = batch.packets().next().unwrap().unwrap() else {
        panic!("expected data");
    };
    let mut bytes = [0; N];
    data.reader().read(&mut bytes).unwrap();
    (data.transaction_id(), bytes)
}

// Test: Drop a partially consumed queue batch while a replacement write blocks.
// Expected: Only consumed packets release space; the unread packet survives,
// the writer resumes after batch drop, and replacement payload/ID stay intact.
#[async_test]
async fn queue_batch_drop_releases_only_consumed_packets() {
    let (mut host, mut guest) = connected_queues(4096);
    let mut writer = host.split().1;
    write_inband(&mut writer, 11, &[0x61; 2000]).await;
    write_inband(&mut writer, 12, &[0x72; 2000]).await;
    let payload: &[&[u8]] = &[&[0x83; 2000]];
    let mut replacement = writer.write(inband_packet(13, payload));
    assert!(futures::poll!(&mut replacement).is_pending());
    {
        let mut reader = guest.split().0;
        let mut batch = reader.read_batch().await.unwrap();
        let first = read_next_batch_data::<2000>(&mut batch);
        assert_eq!(first, (Some(11), [0x61; 2000]));
        assert!(futures::poll!(&mut replacement).is_pending());
    }
    replacement.await.unwrap();
    let second = read_data_bytes::<2000>(&mut guest).await;
    let third = read_data_bytes::<2000>(&mut guest).await;
    assert_eq!(second, (Some(12), [0x72; 2000]));
    assert_eq!(third, (Some(13), [0x83; 2000]));
    assert!(matches!(
        guest.split().0.try_read(),
        Err(TryReadError::Empty)
    ));
}
