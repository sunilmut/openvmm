// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Error-handling unit tests for `storvsc_driver` covering peer disconnect,
//! channel-close cancellation, and malformed negotiation completions.

use super::super::generate_read_packet;
use super::blue_version;
use super::negotiate_peer;
use super::respond;
use crate::PacketError;
use crate::Storvsc;
use crate::StorvscDriver;
use crate::StorvscError;
use crate::StorvscErrorInner;
use guestmem::MemoryRead;
use pal_async::DefaultDriver;
use pal_async::async_test;
use storvsp_protocol::NtStatus;
use storvsp_protocol::Operation;
use storvsp_protocol::Packet;
use storvsp_protocol::SCSI_REQUEST_LEN_MAX;
use test_with_tracing::test;
use vmbus_async::queue::IncomingPacket;
use vmbus_async::queue::OutgoingPacket;
use vmbus_async::queue::Queue;
use vmbus_channel::connected_async_channels;
use vmbus_ring::OutgoingPacketType;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::IntoBytes;

async fn run_bad_negotiation_mode(mode: u8) -> StorvscError {
    let (guest, host) = connected_async_channels(16384);
    let (_sender, receiver) = mesh_channel::channel();
    let mut storvsc = Storvsc::new(guest, blue_version(), receiver).unwrap();
    let server = async {
        let mut queue = Queue::new(host).unwrap();
        if mode == 3 {
            respond(&mut queue, Operation::BEGIN_INITIALIZATION, &[]).await;
        }
        let (mut reader, mut writer) = queue.split();
        let packet = reader.read().await.unwrap();
        let IncomingPacket::Data(data) = &*packet else {
            panic!("expected request");
        };
        let tx = data.transaction_id().unwrap();
        drop(packet);
        let header = Packet {
            operation: Operation::COMPLETE_IO,
            flags: 0,
            status: if mode >= 2 {
                NtStatus::INVALID_DEVICE_STATE
            } else {
                NtStatus::SUCCESS
            },
        };
        let padding = [0; SCSI_REQUEST_LEN_MAX];
        writer
            .batched()
            .try_write(&OutgoingPacket {
                transaction_id: if mode == 0 { tx + 17 } else { tx },
                packet_type: if mode == 1 {
                    OutgoingPacketType::InBandWithCompletion
                } else {
                    OutgoingPacketType::Completion
                },
                payload: &[header.as_bytes(), &padding],
            })
            .unwrap();
    };
    let ((), result) = futures::join!(server, storvsc.negotiate());
    assert!(!storvsc.has_negotiated);
    result.unwrap_err()
}

// IGNORED: Confirmed product bug: public run unwraps failed negotiation.
// Test: Disconnect the peer before initializing the public storage driver.
// Expected: Public run returns an error instead of panicking.
#[async_test]
#[ignore = "Confirmed product bug: public run unwraps the negotiation channel error and panics"]
async fn known_bug_public_run_returns_error_when_peer_disconnects(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mut storvsc = StorvscDriver::new(&source, blue_version());
    let (guest, host) = connected_async_channels(16384);
    drop(host);
    assert!(storvsc.run(guest, 0).await.is_err());
}

async fn expect_one_srb_then_close<M: vmbus_ring::RingMem>(
    host: vmbus_channel::RawAsyncChannel<M>,
    expected: &[u8],
) {
    let mut queue = Queue::new(host).unwrap();
    negotiate_peer(&mut queue).await;
    let (mut reader, _) = queue.split();
    let packet = reader.read().await.unwrap();
    let IncomingPacket::Data(data) = &*packet else {
        panic!("expected data request");
    };
    let mut input = data.reader();
    let header: Packet = input.read_plain().unwrap();
    assert_eq!(header.operation, Operation::EXECUTE_SRB);
    assert_eq!(input.read_n::<u8>(input.len()).unwrap(), expected);
}

// Test: Close the channel after receiving a request, then submit after stop.
// Expected: Pending request returns Cancelled; post-stop send returns
// CompletionError.
#[async_test]
async fn channel_close_cancels_pending_request_and_stopped_requests_fail(driver: DefaultDriver) {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mut storvsc = StorvscDriver::new(&source, blue_version());
    let (guest, host) = connected_async_channels(16384);
    let request = generate_read_packet(0, 0, 0, 7, 512);
    let server = expect_one_srb_then_close(host, request.as_bytes());
    let client = async {
        storvsc.run(guest, 0).await.unwrap();
        assert!(matches!(
            storvsc.send_request(&request, 0x1000, 512).await,
            Err(StorvscError(StorvscErrorInner::Cancelled))
        ));
        storvsc.stop().await;
        assert!(matches!(
            storvsc.send_request(&request, 0x1000, 512).await,
            Err(StorvscError(StorvscErrorInner::CompletionError(_)))
        ));
    };
    futures::join!(server, client);
}

// Test: Negotiate with a wrong transaction, failed status, or in-band reply.
// Expected: Exact PacketError or UnsupportedProtocolVersion is returned and
// negotiation does not complete.
#[async_test]
async fn negotiation_rejects_mismatched_completions_and_unsupported_version(
    _driver: DefaultDriver,
) {
    assert!(matches!(
        run_bad_negotiation_mode(0).await,
        StorvscError(StorvscErrorInner::PacketError(
            PacketError::UnexpectedTransaction(18)
        ))
    ));
    assert!(matches!(
        run_bad_negotiation_mode(1).await,
        StorvscError(StorvscErrorInner::PacketError(
            PacketError::InvalidPacketType
        ))
    ));
    assert!(matches!(
        run_bad_negotiation_mode(2).await,
        StorvscError(StorvscErrorInner::PacketError(
            PacketError::UnexpectedStatus(NtStatus::INVALID_DEVICE_STATE)
        ))
    ));
    assert!(matches!(
        run_bad_negotiation_mode(3).await,
        StorvscError(StorvscErrorInner::UnsupportedProtocolVersion)
    ));
}
