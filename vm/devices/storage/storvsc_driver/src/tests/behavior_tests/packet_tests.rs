// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Packet-encoding and cancellation unit tests for `storvsc_driver` covering
//! GPA-direct range geometry, completion decoding, and no-data commands.

use super::super::generate_read_packet;
use super::super::generate_write_packet;
use super::blue_version;
use super::negotiate_peer;
use super::new_storvsc_pair;
use super::respond;
use crate::Packet as DecodedPacket;
use crate::PacketError;
use crate::Storvsc;
use crate::StorvscDriver;
use crate::StorvscError;
use crate::StorvscErrorInner;
use crate::parse_packet;
use futures::FutureExt;
use guestmem::GuestMemory;
use guestmem::MemoryRead;
use guestmem::MemoryWrite;
use guestmem::ranges::GuestMemoryView;
use pal_async::DefaultDriver;
use pal_async::async_test;
use scsi_defs::ScsiStatus;
use scsi_defs::srb::SrbStatus;
use storvsp_protocol::NtStatus;
use storvsp_protocol::Operation;
use storvsp_protocol::Packet;
use storvsp_protocol::ScsiRequest;
use test_with_tracing::test;
use vmbus_async::queue::IncomingPacket;
use vmbus_async::queue::OutgoingPacket;
use vmbus_async::queue::Queue;
use vmbus_channel::connected_async_channels;
use vmbus_ring::OutgoingPacketType;
use vmbus_ring::gparange::MultiPagedRangeBuf;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

async fn check_request_range(start: u64, len: usize, pages: &[u64]) {
    let (guest, host) = connected_async_channels(16384);
    let (_sender, receiver) = mesh_channel::channel();
    let mut storvsc = Storvsc::new(guest, blue_version(), receiver).unwrap();
    let mut host = Queue::new(host).unwrap();
    let mut request = generate_read_packet(2, 3, 5, 0x1234_5678, len);
    request.data_in = 1;
    request.payload[19] = 0xe7;
    let (sender, mut completion) = mesh_channel::channel();
    storvsc
        .inner
        .send_request(&request, start, len, &mut storvsc.queue.split().1, sender)
        .unwrap();
    let (mut reader, _) = host.split();
    let packet = reader.read().await.unwrap();
    let IncomingPacket::Data(data) = &*packet else {
        panic!("expected SCSI request");
    };
    let mut input = data.reader();
    let header: Packet = input.read_plain().unwrap();
    assert_eq!(header.operation, Operation::EXECUTE_SRB);
    assert_eq!((header.status, header.flags), (NtStatus::SUCCESS, 0));
    assert_eq!(input.read_n::<u8>(input.len()).unwrap(), request.as_bytes());
    assert!(completion.recv().now_or_never().is_none());
    let mut ranges = MultiPagedRangeBuf::new();
    data.read_external_ranges(&mut ranges).unwrap();
    assert_eq!(ranges.range_count(), 1);
    let range = ranges.first().unwrap();
    assert_eq!(
        (range.len(), range.offset(), range.gpns()),
        (len, start as usize % 4096, pages)
    );

    let mem = GuestMemory::allocate(16384);
    let mut expected = vec![0x5a; 16384];
    let pattern: Vec<_> = (0..len).map(|i| (i % 251) as u8).collect();
    expected[start as usize..start as usize + len].copy_from_slice(&pattern);
    mem.write_at(0, &expected).unwrap();
    let mut readback = vec![0; len];
    range.reader(&mem).read(&mut readback).unwrap();
    assert_eq!(readback, pattern);
    let replacement: Vec<_> = pattern.iter().map(|b| b ^ 0xff).collect();
    range.writer(&mem).write(&replacement).unwrap();
    expected[start as usize..start as usize + len].copy_from_slice(&replacement);
    let mut actual = vec![0; 16384];
    mem.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
}

async fn check_completion_payload_len(len: usize) {
    let (guest, host) = connected_async_channels(16384);
    let mut guest = Queue::new(guest).unwrap();
    let mut host = Queue::new(host).unwrap();
    let payload: Vec<_> = (0..len).map(|i| 0x80 + i as u8).collect();
    let header = Packet {
        operation: Operation::COMPLETE_IO,
        flags: 0,
        status: NtStatus::INVALID_DEVICE_STATE,
    };
    host.split()
        .1
        .batched()
        .try_write(&OutgoingPacket {
            transaction_id: 0x1234_5678_9abc_def0,
            packet_type: OutgoingPacketType::Completion,
            payload: &[header.as_bytes(), &payload],
        })
        .unwrap();
    let (mut reader, _) = guest.split();
    let packet = reader.read().await.unwrap();
    let DecodedPacket::Completion(result) = parse_packet(&packet).unwrap() else {
        panic!("expected completion");
    };
    assert_eq!(result.transaction_id, 0x1234_5678_9abc_def0);
    assert_eq!(result.status, NtStatus::INVALID_DEVICE_STATE);
    assert_eq!(&result.data[..len], payload);
    assert!(result.data[len..].iter().all(|&b| b == 0));
}

async fn serve_no_data_commands<M: vmbus_ring::RingMem>(
    host: vmbus_channel::RawAsyncChannel<M>,
    requests: &[ScsiRequest; 2],
    responses: &[ScsiRequest; 2],
) {
    let mut queue = Queue::new(host).unwrap();
    negotiate_peer(&mut queue).await;
    for (request, response) in requests.iter().zip(responses) {
        let (mut reader, mut writer) = queue.split();
        let packet = reader.read().await.unwrap();
        let IncomingPacket::Data(data) = &*packet else {
            panic!("expected no-data SCSI request");
        };
        let tx = data.transaction_id().expect("completion requested");
        let mut ranges = MultiPagedRangeBuf::new();
        data.read_external_ranges(&mut ranges).unwrap();
        assert_eq!(ranges.range_count(), 0);
        let mut input = data.reader();
        let header: Packet = input.read_plain().unwrap();
        assert_eq!(header.operation, Operation::EXECUTE_SRB);
        assert_eq!(input.read_n::<u8>(input.len()).unwrap(), request.as_bytes());
        drop(packet);
        let reply = Packet {
            operation: Operation::COMPLETE_IO,
            flags: 0,
            status: NtStatus::SUCCESS,
        };
        writer
            .batched()
            .try_write(&OutgoingPacket {
                transaction_id: tx,
                packet_type: OutgoingPacketType::Completion,
                payload: &[reply.as_bytes(), response.as_bytes()],
            })
            .unwrap();
    }
}

// Test: Encode SCSI buffers at page starts, page ends, and across pages.
// Expected: Wire requests retain every byte and map only the requested range
// without touching neighboring bytes.
#[async_test]
async fn request_ranges_preserve_offsets_lengths_and_neighbor_bytes(_driver: DefaultDriver) {
    for (start, len, pages) in [
        (4096, 1, &[1u64][..]),
        (8191, 1, &[1][..]),
        (8191, 2, &[1, 2][..]),
        (4608, 4096, &[1, 2][..]),
        (4096, 8192, &[1, 2][..]),
    ] {
        check_request_range(start, len, pages).await;
    }
}

fn no_data_request_pair() -> ([ScsiRequest; 2], [ScsiRequest; 2]) {
    let mut ready = ScsiRequest {
        length: 52,
        path_id: 1,
        target_id: 2,
        lun: 3,
        cdb_length: 6,
        ..FromZeros::new_zeroed()
    };
    ready.payload[0] = 0x00; // TEST_UNIT_READY
    let mut sync = ScsiRequest {
        cdb_length: 10,
        ..ready
    };
    sync.payload[0] = 0x35; // SYNCHRONIZE_CACHE(10)
    let requests = [ready, sync];
    let responses = requests.map(|mut r| {
        r.srb_status.set_status(SrbStatus::SUCCESS);
        r
    });
    (requests, responses)
}

async fn check_bad_completion_header(short: bool) {
    let (guest, host) = connected_async_channels(16384);
    let (mut guest, mut host) = (Queue::new(guest).unwrap(), Queue::new(host).unwrap());
    let header = Packet {
        operation: Operation::QUERY_PROPERTIES,
        flags: 0,
        status: NtStatus::SUCCESS,
    };
    let payload: &[u8] = if short { &[] } else { header.as_bytes() };
    host.split()
        .1
        .batched()
        .try_write(&OutgoingPacket {
            transaction_id: 17,
            packet_type: OutgoingPacketType::Completion,
            payload: &[payload],
        })
        .unwrap();
    let (mut reader, _) = guest.split();
    let packet = reader.read().await.unwrap();
    let Err(StorvscError(StorvscErrorInner::PacketError(err))) = parse_packet(&packet) else {
        panic!("expected packet error");
    };
    if short {
        assert!(matches!(err, PacketError::Access(_)));
    } else {
        assert!(matches!(err, PacketError::NotTransactional));
    }
}

async fn queue_pending_writes<M: vmbus_ring::RingMem + Sync>(
    storvsc: &mut Storvsc<M>,
    host: &mut Queue<M>,
    count: usize,
) -> Vec<mesh_channel::Receiver<crate::StorvscCompletion>> {
    let req = generate_write_packet(2, 1, 3, 7, 512);
    let mut receivers = Vec::new();
    for _ in 0..count {
        let (tx, rx) = mesh_channel::channel();
        storvsc
            .inner
            .send_request(&req, 4096, 512, &mut storvsc.queue.split().1, tx)
            .unwrap();
        receivers.push(rx);
        let (mut reader, _) = host.split();
        assert!(matches!(
            &*reader.read().await.unwrap(),
            IncomingPacket::Data(_)
        ));
    }
    receivers
}

// IGNORED: send_gpa_direct_packet sends an external GPA-direct packet even
// when byte_len == 0 instead of sending an in-band packet with no GPA ranges.
// Test: Send TEST_UNIT_READY and SYNCHRONIZE_CACHE through the public driver.
// Expected: No-data commands request completion with zero external ranges and
// return the peer's exact result.
#[async_test]
#[ignore = "known product bug: zero-length SCSI commands emit GPA-direct ranges instead of in-band"]
async fn public_no_data_commands_complete_without_external_ranges(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mut storvsc = StorvscDriver::new(&source, blue_version());
    let (guest, host) = connected_async_channels(16384);
    let (requests, responses) = no_data_request_pair();
    let server = serve_no_data_commands(host, &requests, &responses);
    let client = async {
        storvsc.run(guest, 0).await.unwrap();
        for ((req, resp), gpa) in requests.iter().zip(&responses).zip([4096, 8191]) {
            let actual = storvsc.send_request(req, gpa, 0).await.unwrap();
            assert_eq!(actual.as_bytes(), resp.as_bytes());
            assert_eq!(actual.srb_status.status(), SrbStatus::SUCCESS);
            assert_eq!(
                (actual.scsi_status, actual.data_transfer_length),
                (ScsiStatus::GOOD, 0)
            );
        }
        storvsc.stop().await;
    };
    futures::join!(server, client);
}

// Test: Decode short and full completions from a ring, plus bad headers.
// Expected: Valid replies preserve bytes and zero-pad tails; short headers and
// non-COMPLETE_IO replies return Access and NotTransactional respectively.
#[async_test]
async fn completion_decoder_preserves_payload_and_rejects_bad_headers(_driver: DefaultDriver) {
    for len in [0, 4, 12, 36, 52] {
        check_completion_payload_len(len).await;
    }
    for short in [false, true] {
        check_bad_completion_header(short).await;
    }
}

// Test: Cancel multiple accepted requests, then submit and complete fresh work.
// Expected: Old receivers each observe one None then Closed; fresh work stays
// pending until replied and preserves its full result.
#[async_test]
async fn cancellation_separates_old_receivers_from_fresh_requests(_driver: DefaultDriver) {
    let (mut storvsc, mut host) = new_storvsc_pair();
    let mut receivers = queue_pending_writes(&mut storvsc, &mut host, 3).await;
    storvsc.inner.cancel_pending_completions().await;
    for rx in &mut receivers {
        assert!(rx.recv().await.unwrap().completion.is_none());
        assert!(matches!(
            rx.recv().await,
            Err(mesh_channel::RecvError::Closed)
        ));
    }
    let mut fresh = generate_read_packet(5, 4, 3, 0x1234, 1024);
    fresh.payload[19] = 0xd7;
    let (tx, mut rx) = mesh_channel::channel();
    storvsc
        .inner
        .send_request(&fresh, 8192, 1024, &mut storvsc.queue.split().1, tx)
        .unwrap();
    assert!(rx.recv().now_or_never().is_none());
    let body = respond(&mut host, Operation::EXECUTE_SRB, fresh.as_bytes()).await;
    assert_eq!(body, fresh.as_bytes());
    let (mut reader, _) = storvsc.queue.split();
    storvsc
        .inner
        .handle_packet(&reader.read().await.unwrap())
        .unwrap();
    let reply = rx.recv().await.unwrap().completion.unwrap();
    assert_eq!(reply.as_bytes(), fresh.as_bytes());
}
