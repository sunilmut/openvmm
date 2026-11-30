// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use guestmem::MemoryWrite;
use guestmem::ranges::GuestMemoryView;
use test_with_tracing::test;
use vmbus_ring::gparange::MultiPagedRangeBuf;

// Test: Encode SCSI buffers at page starts, page ends and across page boundaries.
// Expected: The wire request retains every byte and describes exactly the
//       requested memory, with no writes to the prefix, suffix or peer pages.
#[async_test]
async fn request_ranges_preserve_offsets_lengths_and_neighbor_bytes(_driver: DefaultDriver) {
    for (start, len, pages) in [
        (4096, 0, vec![]),
        (8191, 0, vec![]),
        (4096, 1, vec![1]),
        (8191, 1, vec![1]),
        (8191, 2, vec![1, 2]),
        (4608, 4096, vec![1, 2]),
        (4096, 8192, vec![1, 2]),
    ] {
        let (guest, host) = connected_async_channels(16384);
        let (_sender, receiver) = mesh_channel::channel();
        let mut storvsc = Storvsc::new(guest, error_tests::version(), receiver).unwrap();
        let mut host = Queue::new(host).unwrap();
        let mut request = generate_read_packet(2, 3, 5, 0x12345678, len);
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
        let header: storvsp_protocol::Packet = input.read_plain().unwrap();
        assert_eq!(header.operation, storvsp_protocol::Operation::EXECUTE_SRB);
        assert_eq!(header.status, storvsp_protocol::NtStatus::SUCCESS);
        assert_eq!(header.flags, 0);
        assert_eq!(input.read_n::<u8>(input.len()).unwrap(), request.as_bytes());
        assert!(completion.recv().now_or_never().is_none());
        let mut ranges = MultiPagedRangeBuf::new();
        data.read_external_ranges(&mut ranges).unwrap();
        if len == 0 {
            assert_eq!(ranges.range_count(), 0);
            assert!(ranges.first().is_none());
            assert!(data.transaction_id().is_some());
            continue;
        }
        assert_eq!(ranges.range_count(), 1);
        let range = ranges.first().unwrap();
        assert_eq!(range.len(), len);
        assert_eq!(range.offset(), start as usize % 4096);
        assert_eq!(range.gpns(), pages);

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
}

// Test: Send TEST_UNIT_READY and SYNCHRONIZE_CACHE through the public driver.
// Expected: Both no-data commands request a completion without any GPA ranges,
//       preserve their full SCSI payload, and return the peer's exact result.
#[async_test]
async fn public_no_data_commands_complete_without_external_ranges(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mut storvsc = StorvscDriver::new(&source, error_tests::version());
    let (guest, host) = connected_async_channels(16384);
    let mut ready = storvsp_protocol::ScsiRequest {
        length: 52,
        path_id: 1,
        target_id: 2,
        lun: 3,
        cdb_length: 6,
        ..FromZeros::new_zeroed()
    };
    ready.payload[0] = 0x00; // TEST_UNIT_READY
    let mut sync = ready;
    sync.cdb_length = 10;
    sync.payload[0] = 0x35; // SYNCHRONIZE_CACHE(10)
    let requests = [ready, sync];
    let responses = requests.map(|mut request| {
        request
            .srb_status
            .set_status(scsi_defs::srb::SrbStatus::SUCCESS);
        request
    });
    let server = async {
        let mut queue = Queue::new(host).unwrap();
        negotiate_peer(&mut queue).await;
        for (request, response) in requests.iter().zip(&responses) {
            let (mut reader, mut writer) = queue.split();
            let packet = reader.read().await.unwrap();
            let IncomingPacket::Data(data) = &*packet else {
                panic!("expected no-data SCSI request");
            };
            let transaction_id = data.transaction_id().expect("completion requested");
            let mut ranges = MultiPagedRangeBuf::new();
            data.read_external_ranges(&mut ranges).unwrap();
            assert_eq!(ranges.range_count(), 0);
            let mut input = data.reader();
            let header: storvsp_protocol::Packet = input.read_plain().unwrap();
            assert_eq!(header.operation, storvsp_protocol::Operation::EXECUTE_SRB);
            assert_eq!(header.flags, 0);
            assert_eq!(header.status, storvsp_protocol::NtStatus::SUCCESS);
            assert_eq!(input.read_n::<u8>(input.len()).unwrap(), request.as_bytes());
            drop(packet);
            let header = storvsp_protocol::Packet {
                operation: storvsp_protocol::Operation::COMPLETE_IO,
                flags: 0,
                status: storvsp_protocol::NtStatus::SUCCESS,
            };
            writer
                .batched()
                .try_write(&OutgoingPacket {
                    transaction_id,
                    packet_type: OutgoingPacketType::Completion,
                    payload: &[header.as_bytes(), response.as_bytes()],
                })
                .unwrap();
        }
    };
    let client = async {
        storvsc.run(guest, 0).await.unwrap();
        for ((request, response), gpa) in requests.iter().zip(&responses).zip([4096, 8191]) {
            let actual = storvsc.send_request(request, gpa, 0).await.unwrap();
            assert_eq!(actual.as_bytes(), response.as_bytes());
            assert_eq!(
                actual.srb_status.status(),
                scsi_defs::srb::SrbStatus::SUCCESS
            );
            assert_eq!(actual.scsi_status, scsi_defs::ScsiStatus::GOOD);
            assert_eq!(actual.data_transfer_length, 0);
        }
        storvsc.stop().await;
    };
    futures::join!(server, client);
}

// Test: Decode short and full completions from a real in-memory ring.
// Expected: Preserve transaction, status and payload bytes, zero-fill missing
//       bytes and reject a short header or a non-COMPLETE_IO operation exactly.
#[async_test]
async fn completion_decoder_preserves_payload_and_rejects_bad_headers(_driver: DefaultDriver) {
    for len in [0, 4, 12, 36, 52] {
        let (guest, host) = connected_async_channels(16384);
        let mut guest = Queue::new(guest).unwrap();
        let mut host = Queue::new(host).unwrap();
        let payload: Vec<_> = (0..len).map(|i| 0x80 + i as u8).collect();
        let header = storvsp_protocol::Packet {
            operation: storvsp_protocol::Operation::COMPLETE_IO,
            flags: 0,
            status: storvsp_protocol::NtStatus::INVALID_DEVICE_STATE,
        };
        host.split()
            .1
            .batched()
            .try_write(&OutgoingPacket {
                transaction_id: 0x123456789abcdef0,
                packet_type: OutgoingPacketType::Completion,
                payload: &[header.as_bytes(), &payload],
            })
            .unwrap();
        let (mut reader, _) = guest.split();
        let packet = reader.read().await.unwrap();
        let Packet::Completion(result) = parse_packet(&packet).unwrap() else {
            panic!("expected completion");
        };
        assert_eq!(result.transaction_id, 0x123456789abcdef0);
        assert_eq!(
            result.status,
            storvsp_protocol::NtStatus::INVALID_DEVICE_STATE
        );
        assert_eq!(&result.data[..len], payload);
        assert!(result.data[len..].iter().all(|&b| b == 0));
    }
    for short in [false, true] {
        let (guest, host) = connected_async_channels(16384);
        let mut guest = Queue::new(guest).unwrap();
        let mut host = Queue::new(host).unwrap();
        let header = storvsp_protocol::Packet {
            operation: storvsp_protocol::Operation::QUERY_PROPERTIES,
            flags: 0,
            status: storvsp_protocol::NtStatus::SUCCESS,
        };
        host.split()
            .1
            .batched()
            .try_write(&OutgoingPacket {
                transaction_id: 17,
                packet_type: OutgoingPacketType::Completion,
                payload: &[if short { &[] } else { header.as_bytes() }],
            })
            .unwrap();
        let (mut reader, _) = guest.split();
        let packet = reader.read().await.unwrap();
        let Err(StorvscError(StorvscErrorInner::PacketError(error))) = parse_packet(&packet) else {
            panic!("expected packet error");
        };
        if short {
            assert!(matches!(error, PacketError::Access(_)));
        } else {
            assert!(matches!(error, PacketError::NotTransactional));
        }
    }
}

// Test: Cancel multiple accepted requests, then submit and complete fresh work.
// Expected: Every old receiver gets one cancellation, fresh work stays pending
//       until its own reply, and the reply preserves the complete result.
#[async_test]
async fn cancellation_separates_old_receivers_from_fresh_requests(_driver: DefaultDriver) {
    let (guest, host) = connected_async_channels(16384);
    let (_sender, receiver) = mesh_channel::channel();
    let mut storvsc = Storvsc::new(guest, error_tests::version(), receiver).unwrap();
    let mut host = Queue::new(host).unwrap();
    let request = generate_write_packet(2, 1, 3, 7, 512);
    let mut receivers = Vec::new();
    for _ in 0..3 {
        let (sender, receiver) = mesh_channel::channel();
        storvsc
            .inner
            .send_request(&request, 4096, 512, &mut storvsc.queue.split().1, sender)
            .unwrap();
        receivers.push(receiver);
        let (mut reader, _) = host.split();
        let packet = reader.read().await.unwrap();
        assert!(matches!(&*packet, IncomingPacket::Data(_)));
    }
    storvsc.inner.cancel_pending_completions().await;
    for receiver in &mut receivers {
        assert!(receiver.recv().await.unwrap().completion.is_none());
        assert!(receiver.recv().await.is_err());
    }
    let mut fresh = generate_read_packet(5, 4, 3, 0x1234, 1024);
    fresh.payload[19] = 0xd7;
    let (sender, mut receiver) = mesh_channel::channel();
    storvsc
        .inner
        .send_request(&fresh, 8192, 1024, &mut storvsc.queue.split().1, sender)
        .unwrap();
    assert!(receiver.recv().now_or_never().is_none());
    assert_eq!(
        respond(
            &mut host,
            storvsp_protocol::Operation::EXECUTE_SRB,
            fresh.as_bytes()
        )
        .await,
        fresh.as_bytes()
    );
    let (mut reader, _) = storvsc.queue.split();
    let packet = reader.read().await.unwrap();
    storvsc.inner.handle_packet(&packet).unwrap();
    assert_eq!(
        receiver
            .recv()
            .await
            .unwrap()
            .completion
            .unwrap()
            .as_bytes(),
        fresh.as_bytes()
    );
}
