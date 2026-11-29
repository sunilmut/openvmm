// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;
use user_driver::lockmem::LockedMemory;
use user_driver::memory::MemoryBlock;
use vmbus_ring::{IncomingRing, OutgoingRing};

fn memory_pair() -> (
    RawAsyncChannel<MemoryBlockRingBuffer>,
    MessagePipe<MemoryBlockRingBuffer>,
) {
    let incoming = MemoryBlock::new(LockedMemory::new(5 * 4096).unwrap());
    let outgoing = MemoryBlock::new(LockedMemory::new(5 * 4096).unwrap());
    let (guest, host) = connected_async_channels(16384);
    let guest = RawAsyncChannel {
        in_ring: IncomingRing::new(MemoryBlockRingBuffer::new(incoming.clone())).unwrap(),
        out_ring: OutgoingRing::new(MemoryBlockRingBuffer::new(outgoing.clone())).unwrap(),
        signal: guest.signal,
    };
    let host = RawAsyncChannel {
        in_ring: IncomingRing::new(MemoryBlockRingBuffer::new(outgoing)).unwrap(),
        out_ring: OutgoingRing::new(MemoryBlockRingBuffer::new(incoming)).unwrap(),
        signal: host.signal,
    };
    (guest, MessagePipe::new(host).unwrap())
}

struct ClientWorker {
    ic: ShutdownGuestIc,
    channel: ShutdownGuestChannel,
}
impl AsyncRun<()> for ClientWorker {
    async fn run(&mut self, stop: &mut StopTask<'_>, _: &mut ()) -> Result<(), Cancelled> {
        self.ic.run(stop, &mut self.channel).await
    }
}

// Test: Open the public client with MemoryBlock-backed rings, run negotiated
//       shutdown I/O, stop/resume it, and send shutdown without renegotiating.
// Expected: The client accepts its offer and reports no save/restore support.
//       Public run forwards exact requests/replies; stop/resume retains versions
//       without duplicate notification or response.
#[async_test]
async fn public_open_run_stop_and_resume_preserve_shutdown_protocol(driver: DefaultDriver) {
    let (guest, mut host) = memory_pair();
    let mut ic = ShutdownGuestIc::new();
    assert_eq!(ic.instance_id(), INSTANCE_ID);
    assert!(matches!(
        ic.offer(&FromZeros::new_zeroed()),
        OfferResponse::Open
    ));
    assert!(ic.supports_save_restore().is_none());
    let mut notifier = ic.get_shutdown_notifier();
    let channel = ic.open(0, guest).unwrap();
    let mut task = TaskControl::new(ClientWorker { ic, channel });
    task.insert(&driver, "shutdown-public-lifecycle", ());
    assert!(task.start());
    let packet = negotiation(&[FRAMEWORK_VERSION_1], &[SHUTDOWN_VERSION_3_1], true);
    host.send(&packet).await.unwrap();
    let response = receive(&driver, &mut host).await;
    assert_eq!(
        response,
        negotiation_response([FRAMEWORK_VERSION_1, SHUTDOWN_VERSION_3_1], true)
    );
    for iteration in 0..2 {
        host.send(&shutdown_packet(false, false, iteration != 0))
            .await
            .unwrap();
        with_timeout(&driver, notifier.recv())
            .await
            .unwrap()
            .handle_sync(|params| {
                assert!(matches!(params.shutdown_type, ShutdownType::PowerOff));
                assert_eq!(params.force, iteration != 0);
                ShutdownResult::Ok
            });
        assert_eq!(
            receive(&driver, &mut host).await,
            shutdown_response(Status::SUCCESS)
        );
        stop_with_timeout(&mut task, &driver).await;
        assert!(notifier.recv().now_or_never().is_none());
        assert!(host.recv(&mut [0; 4096]).now_or_never().is_none());
        if iteration == 0 {
            assert!(task.start());
        }
    }
    task.task_mut().ic.close(0);
}

// Test: Stop the public client after its listener accepts a shutdown RPC,
//       complete that RPC while stopped, and resume with a negotiation fence.
// Expected: The accepted request's exact reply precedes the fence response;
//       cancellation must not silently lose the host's acknowledgment.
#[async_test]
async fn stop_during_accepted_shutdown_preserves_acknowledgment(driver: DefaultDriver) {
    let (guest, mut host) = memory_pair();
    let mut ic = ShutdownGuestIc::new();
    let mut notifier = ic.get_shutdown_notifier();
    let channel = ic.open(0, guest).unwrap();
    let mut task = TaskControl::new(ClientWorker { ic, channel });
    task.insert(&driver, "shutdown-accepted-stop", ());
    assert!(task.start());
    let packet = negotiation(&[FRAMEWORK_VERSION_1], &[SHUTDOWN_VERSION_3_1], true);
    with_timeout(&driver, host.send(&packet)).await.unwrap();
    receive(&driver, &mut host).await;
    with_timeout(&driver, host.send(&shutdown_packet(false, false, true)))
        .await
        .unwrap();
    let request = with_timeout(&driver, notifier.recv()).await.unwrap();
    assert!(host.recv(&mut [0; 4096]).now_or_never().is_none());
    stop_with_timeout(&mut task, &driver).await;
    request.handle_sync(|params| {
        assert!(matches!(params.shutdown_type, ShutdownType::PowerOff));
        assert!(params.force);
        ShutdownResult::Ok
    });
    assert!(task.start());
    with_timeout(&driver, host.send(&packet)).await.unwrap();
    let first_response = receive(&driver, &mut host).await;
    stop_with_timeout(&mut task, &driver).await;
    assert_eq!(first_response, shutdown_response(Status::SUCCESS));
    assert!(task.start());
    let fence_response = receive(&driver, &mut host).await;
    stop_with_timeout(&mut task, &driver).await;
    assert_eq!(
        fence_response,
        negotiation_response([FRAMEWORK_VERSION_1, SHUTDOWN_VERSION_3_1], true)
    );
    assert!(host.recv(&mut [0; 4096]).now_or_never().is_none());
    assert!(notifier.recv().now_or_never().is_none());
}

// Test: Interrupt an accepted shutdown using a public TaskControl update,
//       complete its RPC in the update, and fence the automatically resumed run.
// Expected: The exact shutdown acknowledgment precedes the negotiation reply;
//       a transient control request must not withdraw an accepted shutdown.
#[async_test]
async fn control_update_preserves_accepted_shutdown_acknowledgment(driver: DefaultDriver) {
    let (guest, mut host) = memory_pair();
    let mut ic = ShutdownGuestIc::new();
    let mut notifier = ic.get_shutdown_notifier();
    let channel = ic.open(0, guest).unwrap();
    let mut task = TaskControl::new(ClientWorker { ic, channel });
    task.insert(&driver, "shutdown-accepted-update", ());
    assert!(task.start());
    let packet = negotiation(&[FRAMEWORK_VERSION_1], &[SHUTDOWN_VERSION_3_1], true);
    with_timeout(&driver, host.send(&packet)).await.unwrap();
    receive(&driver, &mut host).await;
    with_timeout(&driver, host.send(&shutdown_packet(false, false, true)))
        .await
        .unwrap();
    let request = with_timeout(&driver, notifier.recv()).await.unwrap();
    assert!(host.recv(&mut [0; 4096]).now_or_never().is_none());
    let (updated, update_done) = mesh::oneshot();
    task.update_with(move |_, _| {
        request.handle_sync(|params| {
            assert!(matches!(params.shutdown_type, ShutdownType::PowerOff));
            assert!(params.force);
            ShutdownResult::Ok
        });
        updated.send(());
    });
    with_timeout(&driver, update_done).await.unwrap();
    with_timeout(&driver, host.send(&packet)).await.unwrap();
    let first_response = receive(&driver, &mut host).await;
    stop_with_timeout(&mut task, &driver).await;
    assert_eq!(first_response, shutdown_response(Status::SUCCESS));
    assert!(task.start());
    let fence_response = receive(&driver, &mut host).await;
    stop_with_timeout(&mut task, &driver).await;
    assert_eq!(
        fence_response,
        negotiation_response([FRAMEWORK_VERSION_1, SHUTDOWN_VERSION_3_1], true)
    );
    assert!(host.recv(&mut [0; 4096]).now_or_never().is_none());
    assert!(notifier.recv().now_or_never().is_none());
}

// Test: Cancel a completed shutdown acknowledgment while its outgoing ring is
//       full, then resume the public runner with a different negotiation queued.
// Expected: Fillers are intact, the frozen custom-status reply appears exactly
//       once before renegotiation, and no second listener RPC is issued.
#[async_test]
async fn cancelled_full_ring_send_preserves_frozen_reply_without_duplicates(driver: DefaultDriver) {
    let (guest, mut host) = memory_pair();
    let mut ic = ShutdownGuestIc::new();
    let mut notifier = ic.get_shutdown_notifier();
    let mut channel = ic.open(0, guest).unwrap();
    channel
        .handle_host_message(
            &negotiation(&[FRAMEWORK_VERSION_1], &[SHUTDOWN_VERSION_3_1], true),
            &ic,
        )
        .await;
    assert_eq!(
        receive(&driver, &mut host).await,
        negotiation_response([FRAMEWORK_VERSION_1, SHUTDOWN_VERSION_3_1], true)
    );
    let filler = [0xa5; 20];
    let mut fillers = 0;
    for _ in 0..512 {
        match channel.pipe.try_send(&filler) {
            Ok(()) => fillers += 1,
            Err(err) => {
                assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
                break;
            }
        }
    }
    assert!(fillers > 0 && fillers < 512);
    let mut packet = shutdown_packet(false, false, true);
    let mut header = hyperv_ic_protocol::Header::read_from_prefix(&packet)
        .unwrap()
        .0;
    header.transaction_id = 0xfe;
    header.flags = hyperv_ic_protocol::HeaderFlags::new().with_request(true);
    packet[..size_of_val(&header)].copy_from_slice(header.as_bytes());
    let mut pending = Box::pin(channel.handle_host_message(&packet, &ic));
    assert!(pending.as_mut().now_or_never().is_none());
    with_timeout(&driver, notifier.recv())
        .await
        .unwrap()
        .handle_sync(|params| {
            assert!(matches!(params.shutdown_type, ShutdownType::PowerOff));
            assert!(params.force);
            ShutdownResult::Failed(0x80070005)
        });
    // This poll consumes the listener result and reaches the full-ring send.
    assert!(pending.as_mut().now_or_never().is_none());
    drop(pending);
    with_timeout(
        &driver,
        host.send(&negotiation(
            &[FRAMEWORK_VERSION_3],
            &[SHUTDOWN_VERSION_3_2],
            false,
        )),
    )
    .await
    .unwrap();
    let mut task = TaskControl::new(ClientWorker { ic, channel });
    task.insert(&driver, "shutdown-full-send", ());
    assert!(task.start());
    for _ in 0..fillers {
        assert_eq!(receive(&driver, &mut host).await, filler);
    }
    let response = receive(&driver, &mut host).await;
    let fence_response = receive(&driver, &mut host).await;
    stop_with_timeout(&mut task, &driver).await;
    let expected = hyperv_ic_protocol::Header {
        framework_version: FRAMEWORK_VERSION_1,
        message_version: SHUTDOWN_VERSION_3_1,
        message_type: hyperv_ic_protocol::MessageType::SHUTDOWN,
        transaction_id: 0xfe,
        status: Status(0x80070005),
        flags: hyperv_ic_protocol::HeaderFlags::new().with_response(true),
        ..FromZeros::new_zeroed()
    };
    assert_eq!(response, expected.as_bytes());
    assert_eq!(
        fence_response,
        negotiation_response([FRAMEWORK_VERSION_3, SHUTDOWN_VERSION_3_2], false)
    );
    assert!(host.recv(&mut [0; 4096]).now_or_never().is_none());
    assert!(notifier.recv().now_or_never().is_none());
}
