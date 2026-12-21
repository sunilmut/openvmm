// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral unit tests for `storvsc_driver` covering driver lifecycle,
//! reconnects, ENUMERATE_BUS handling, and out-of-order completion routing.

use super::generate_read_packet;
use super::generate_write_packet;
use crate::Storvsc;
use crate::StorvscCompletion;
use crate::StorvscDriver;
use crate::StorvscError;
use crate::StorvscErrorInner;
use futures::FutureExt;
use guestmem::MemoryRead;
use pal_async::DefaultDriver;
use pal_async::async_test;
use scsi_defs::ScsiStatus;
use storvsp_protocol::ChannelProperties;
use storvsp_protocol::NtStatus;
use storvsp_protocol::Operation;
use storvsp_protocol::Packet;
use storvsp_protocol::ProtocolVersion;
use storvsp_protocol::SCSI_REQUEST_LEN_MAX;
use storvsp_protocol::ScsiRequest;
use storvsp_protocol::VERSION_BLUE;
use test_with_tracing::test;
use vmbus_async::queue::IncomingPacket;
use vmbus_async::queue::OutgoingPacket;
use vmbus_async::queue::Queue;
use vmbus_channel::connected_async_channels;
use vmbus_ring::FlatRingMem;
use vmbus_ring::OutgoingPacketType;
use vmbus_ring::RingMem;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

mod error_tests;
mod packet_tests;

pub(super) fn blue_version() -> ProtocolVersion {
    ProtocolVersion {
        major_minor: VERSION_BLUE,
        reserved: 0,
    }
}

pub(super) async fn respond<M: RingMem>(
    queue: &mut Queue<M>,
    expected: Operation,
    response: &[u8],
) -> Vec<u8> {
    let (mut reader, mut writer) = queue.split();
    let packet = reader.read().await.unwrap();
    let IncomingPacket::Data(data) = &*packet else {
        panic!("expected data request");
    };
    let transaction = data.transaction_id().unwrap();
    let mut input = data.reader();
    let header: Packet = input.read_plain().unwrap();
    assert_eq!(header.operation, expected);
    assert_eq!(header.status, NtStatus::SUCCESS);
    assert_eq!(header.flags, 0);
    let body = input.read_n(input.len()).unwrap();
    assert_eq!(body.len(), SCSI_REQUEST_LEN_MAX);
    drop(packet);
    let header = Packet {
        operation: Operation::COMPLETE_IO,
        flags: 0,
        status: NtStatus::SUCCESS,
    };
    let padding = vec![0; SCSI_REQUEST_LEN_MAX - response.len()];
    writer
        .batched()
        .try_write(&OutgoingPacket {
            transaction_id: transaction,
            packet_type: OutgoingPacketType::Completion,
            payload: &[header.as_bytes(), response, &padding],
        })
        .unwrap();
    body
}

pub(super) async fn negotiate_peer<M: RingMem>(queue: &mut Queue<M>) {
    for (index, operation) in [
        Operation::BEGIN_INITIALIZATION,
        Operation::QUERY_PROTOCOL_VERSION,
        Operation::QUERY_PROPERTIES,
        Operation::END_INITIALIZATION,
    ]
    .into_iter()
    .enumerate()
    {
        let body = respond(queue, operation, ChannelProperties::new_zeroed().as_bytes()).await;
        if index == 1 {
            assert_eq!(&body[..4], &[0, 6, 0, 0]);
            assert!(body[4..].iter().all(|&b| b == 0));
        } else {
            assert!(body.iter().all(|&b| b == 0));
        }
    }
}

fn write_enumerate_bus<M: RingMem>(queue: &mut Queue<M>) {
    let header = Packet {
        operation: Operation::ENUMERATE_BUS,
        flags: 0,
        status: NtStatus::SUCCESS,
    };
    queue
        .split()
        .1
        .batched()
        .try_write(&OutgoingPacket {
            transaction_id: 0x1234,
            packet_type: OutgoingPacketType::InBandNoCompletion,
            payload: &[header.as_bytes(), &[0; SCSI_REQUEST_LEN_MAX]],
        })
        .unwrap();
}

async fn submit_and_capture_tx<M: RingMem + Sync>(
    storvsc: &mut Storvsc<M>,
    host: &mut Queue<M>,
    request: &ScsiRequest,
) -> (u64, mesh_channel::Receiver<StorvscCompletion>) {
    let (sender, receiver) = mesh_channel::channel();
    storvsc
        .inner
        .send_request(request, 0x1000, 4096, &mut storvsc.queue.split().1, sender)
        .unwrap();
    let (mut reader, _) = host.split();
    let packet = reader.read().await.unwrap();
    let IncomingPacket::Data(data) = &*packet else {
        panic!("expected data request");
    };
    let transaction = data.transaction_id().unwrap();
    let mut input = data.reader();
    let header: Packet = input.read_plain().unwrap();
    assert_eq!(header.operation, Operation::EXECUTE_SRB);
    assert_eq!(input.read_n::<u8>(input.len()).unwrap(), request.as_bytes());
    (transaction, receiver)
}

async fn complete_and_verify<M: RingMem + Sync>(
    storvsc: &mut Storvsc<M>,
    host: &mut Queue<M>,
    tx_id: u64,
    reply: &ScsiRequest,
    receivers: &mut [mesh_channel::Receiver<StorvscCompletion>],
    completed: &mut [bool],
    index: usize,
) {
    let header = Packet {
        operation: Operation::COMPLETE_IO,
        flags: 0,
        status: NtStatus::SUCCESS,
    };
    host.split()
        .1
        .batched()
        .try_write(&OutgoingPacket {
            transaction_id: tx_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[header.as_bytes(), reply.as_bytes()],
        })
        .unwrap();
    let (mut reader, _) = storvsc.queue.split();
    let packet = reader.read().await.unwrap();
    storvsc.inner.handle_packet(packet.as_ref()).unwrap();
    let result = receivers[index].recv().await.unwrap().completion.unwrap();
    assert_eq!(result.as_bytes(), reply.as_bytes());
    completed[index] = true;
    for (i, rx) in receivers.iter_mut().enumerate() {
        if !completed[i] {
            assert!(rx.recv().now_or_never().is_none());
        }
    }
}

async fn run_driver_round_trip(
    storvsc: &mut StorvscDriver<FlatRingMem>,
    iteration: u32,
    requests: &[ScsiRequest; 2],
) {
    let (guest, host) = connected_async_channels(16384);
    let server = async {
        let mut queue = Queue::new(host).unwrap();
        negotiate_peer(&mut queue).await;
        for expected in requests {
            let body = respond(&mut queue, Operation::EXECUTE_SRB, expected.as_bytes()).await;
            assert_eq!(body, expected.as_bytes());
        }
    };
    let client = async {
        storvsc.run(guest, iteration).await.unwrap();
        for expected in requests {
            let reply = storvsc.send_request(expected, 4096, 4096).await.unwrap();
            assert_eq!(reply.as_bytes(), expected.as_bytes());
        }
        storvsc.stop().await;
    };
    futures::join!(server, client);
}

// Test: Receive ENUMERATE_BUS between two requests on the same connection.
// Expected: Notification produces no reply and the second request completes.
#[async_test]
async fn enumerate_bus_preserves_request_processing(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mut storvsc = StorvscDriver::new(&source, blue_version());
    let (guest, host) = connected_async_channels(16384);
    let reqs = [
        generate_read_packet(1, 2, 3, 0x1234, 512),
        generate_write_packet(3, 2, 1, 0x5678, 1024),
    ];
    let server = async {
        let mut queue = Queue::new(host).unwrap();
        negotiate_peer(&mut queue).await;
        let b0 = respond(&mut queue, Operation::EXECUTE_SRB, reqs[0].as_bytes()).await;
        assert_eq!(b0, reqs[0].as_bytes());
        write_enumerate_bus(&mut queue);
        let b1 = respond(&mut queue, Operation::EXECUTE_SRB, reqs[1].as_bytes()).await;
        assert_eq!(b1, reqs[1].as_bytes());
    };
    let client = async {
        storvsc.run(guest, 0).await.unwrap();
        for req in &reqs {
            let len = req.data_transfer_length as usize;
            let reply = storvsc.send_request(req, 4096, len).await.unwrap();
            assert_eq!(reply.as_bytes(), req.as_bytes());
        }
        storvsc.stop().await;
    };
    futures::join!(server, client);
}

// Test: Initialize the public driver, exchange binary requests, and reconnect.
// Expected: Uninitialized sends fail; fresh runs preserve exact completions.
#[async_test]
async fn public_driver_runs_stops_and_reconnects_with_exact_completions(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mut storvsc = StorvscDriver::new(&source, blue_version());
    let write = generate_write_packet(2, 1, 3, 0x1234, 4096);
    let read = generate_read_packet(2, 1, 3, 0x1234, 4096);
    assert_eq!(
        &write.payload[..10],
        &[0x2a, 0, 0, 0, 0x12, 0x34, 0, 0, 8, 0]
    );
    assert_eq!(
        &read.payload[..10],
        &[0x28, 0, 0, 0, 0x12, 0x34, 0, 0, 8, 0]
    );
    assert!(matches!(
        storvsc.send_request(&write, 0x1000, 4096).await,
        Err(StorvscError(StorvscErrorInner::Uninitialized))
    ));
    for iteration in 0..2 {
        run_driver_round_trip(&mut storvsc, iteration, &[write, read]).await;
    }
}

pub(super) fn new_storvsc_pair() -> (Storvsc<FlatRingMem>, Queue<FlatRingMem>) {
    let (guest, host) = connected_async_channels(16384);
    let (_sender, receiver) = mesh_channel::channel();
    let storvsc = Storvsc::new(guest, blue_version(), receiver).unwrap();
    (storvsc, Queue::new(host).unwrap())
}

fn check_condition_reply(mut request: ScsiRequest) -> ScsiRequest {
    request.scsi_status = ScsiStatus::CHECK_CONDITION;
    request.sense_info_ex_length = 3;
    request.payload = [0x70; 20];
    request.data_transfer_length -= 256;
    request
}

// Test: Return three outstanding requests' distinct completions out of order.
// Expected: Each receiver gets only its own reply; others stay pending.
#[async_test]
async fn reordered_completions_preserve_outstanding_request_identity(_driver: DefaultDriver) {
    let (mut storvsc, mut host) = new_storvsc_pair();
    let requests = [
        generate_write_packet(2, 1, 3, 7, 512),
        generate_read_packet(1, 2, 4, 0x1122, 1024),
        generate_read_packet(3, 0, 5, 0x3344, 2048),
    ];
    let mut receivers = Vec::new();
    let mut txs = Vec::new();
    for request in &requests {
        let (tx, rx) = submit_and_capture_tx(&mut storvsc, &mut host, request).await;
        assert!(!txs.contains(&tx));
        txs.push(tx);
        receivers.push(rx);
    }
    let replies = requests.map(check_condition_reply);
    let mut done = [false; 3];
    for i in [2, 0, 1] {
        complete_and_verify(
            &mut storvsc,
            &mut host,
            txs[i],
            &replies[i],
            &mut receivers,
            &mut done,
            i,
        )
        .await;
    }
}
