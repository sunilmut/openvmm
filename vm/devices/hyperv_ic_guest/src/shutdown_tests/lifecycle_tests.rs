// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Linux lifecycle unit tests for `ShutdownGuestIc` using `MemoryBlock`-backed
//! VMBus rings, covering public open/run/stop/resume and cancellation behavior.

use super::super::FRAMEWORK_VERSION_1;
use super::super::FRAMEWORK_VERSION_3;
use super::super::INSTANCE_ID;
use super::super::MemoryBlockRingBuffer;
use super::super::OfferResponse;
use super::super::SHUTDOWN_VERSION_3_1;
use super::super::SHUTDOWN_VERSION_3_2;
use super::super::ShutdownGuestChannel;
use super::super::ShutdownGuestIc;
use super::super::ShutdownParams;
use super::super::ShutdownResult;
use super::super::ShutdownType;
use super::super::Status;
use super::super::stop_with_timeout;
use super::super::with_timeout;
use super::negotiation;
use super::negotiation_response;
use super::receive;
use super::shutdown_packet;
use super::shutdown_response;
use futures::FutureExt;
use hyperv_ic_protocol::Header;
use hyperv_ic_protocol::HeaderFlags;
use hyperv_ic_protocol::MessageType;
use mesh::rpc::Rpc;
use pal_async::DefaultDriver;
use pal_async::async_test;
use task_control::AsyncRun;
use task_control::Cancelled;
use task_control::StopTask;
use task_control::TaskControl;
use test_with_tracing::test;
use user_driver::lockmem::LockedMemory;
use user_driver::memory::MemoryBlock;
use vmbus_async::async_dgram::AsyncRecvExt;
use vmbus_async::async_dgram::AsyncSendExt;
use vmbus_async::pipe::MessagePipe;
use vmbus_channel::RawAsyncChannel;
use vmbus_channel::connected_async_channels;
use vmbus_relay_intercept_device::SimpleVmbusClientDevice;
use vmbus_relay_intercept_device::SimpleVmbusClientDeviceAsync;
use vmbus_ring::IncomingRing;
use vmbus_ring::OutgoingRing;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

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

async fn start_negotiated_client(
    driver: &DefaultDriver,
    name: &str,
) -> (
    TaskControl<ClientWorker, ()>,
    MessagePipe<MemoryBlockRingBuffer>,
    mesh::Receiver<Rpc<ShutdownParams, ShutdownResult>>,
    Vec<u8>,
) {
    let (guest, mut host) = memory_pair();
    let mut ic = ShutdownGuestIc::new();
    let notifier = ic.get_shutdown_notifier();
    let channel = ic.open(0, guest).unwrap();
    let mut task = TaskControl::new(ClientWorker { ic, channel });
    task.insert(driver, name, ());
    assert!(task.start());
    let neg = negotiation(&[FRAMEWORK_VERSION_1], &[SHUTDOWN_VERSION_3_1], true);
    with_timeout(driver, host.send(&neg)).await.unwrap();
    let expected = negotiation_response([FRAMEWORK_VERSION_1, SHUTDOWN_VERSION_3_1], true);
    assert_eq!(receive(driver, &mut host).await, expected);
    (task, host, notifier, neg)
}

async fn assert_shutdown_precedes_fence(
    driver: &DefaultDriver,
    task: &mut TaskControl<ClientWorker, ()>,
    host: &mut MessagePipe<MemoryBlockRingBuffer>,
    notifier: &mut mesh::Receiver<Rpc<ShutdownParams, ShutdownResult>>,
    neg: &[u8],
) {
    with_timeout(driver, host.send(neg)).await.unwrap();
    let first_response = receive(driver, host).await;
    stop_with_timeout(task, driver).await;
    assert_eq!(first_response, shutdown_response(Status::SUCCESS));
    assert!(task.start());
    let fence_response = receive(driver, host).await;
    stop_with_timeout(task, driver).await;
    let expected_fence = negotiation_response([FRAMEWORK_VERSION_1, SHUTDOWN_VERSION_3_1], true);
    assert_eq!(fence_response, expected_fence);
    assert!(host.recv(&mut [0; 4096]).now_or_never().is_none());
    assert!(notifier.recv().now_or_never().is_none());
}

fn fill_outgoing_ring(channel: &mut ShutdownGuestChannel, filler: &[u8]) -> usize {
    let mut count = 0;
    for _ in 0..512 {
        match channel.pipe.try_send(filler) {
            Ok(()) => count += 1,
            Err(err) => {
                assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
                break;
            }
        }
    }
    assert!(count > 0 && count < 512);
    count
}

async fn run_poweroff_and_stop(
    driver: &DefaultDriver,
    task: &mut TaskControl<ClientWorker, ()>,
    host: &mut MessagePipe<MemoryBlockRingBuffer>,
    notifier: &mut mesh::Receiver<Rpc<ShutdownParams, ShutdownResult>>,
    force: bool,
) {
    let pkt = shutdown_packet(false, false, force);
    host.send(&pkt).await.unwrap();
    with_timeout(driver, notifier.recv())
        .await
        .unwrap()
        .handle_sync(|p| {
            assert!(matches!(p.shutdown_type, ShutdownType::PowerOff));
            assert_eq!(p.force, force);
            ShutdownResult::Ok
        });
    assert_eq!(
        receive(driver, host).await,
        shutdown_response(Status::SUCCESS)
    );
    stop_with_timeout(task, driver).await;
    assert!(notifier.recv().now_or_never().is_none());
    assert!(host.recv(&mut [0; 4096]).now_or_never().is_none());
}

async fn setup_cancelled_full_ring(
    driver: &DefaultDriver,
    filler: &[u8],
) -> (
    ShutdownGuestIc,
    ShutdownGuestChannel,
    MessagePipe<MemoryBlockRingBuffer>,
    mesh::Receiver<Rpc<ShutdownParams, ShutdownResult>>,
    usize,
) {
    let (guest, mut host) = memory_pair();
    let mut ic = ShutdownGuestIc::new();
    let mut notifier = ic.get_shutdown_notifier();
    let mut channel = ic.open(0, guest).unwrap();
    let neg1 = negotiation(&[FRAMEWORK_VERSION_1], &[SHUTDOWN_VERSION_3_1], true);
    channel.handle_host_message(&neg1, &ic).await;
    let _ = receive(driver, &mut host).await;
    let fillers = fill_outgoing_ring(&mut channel, filler);
    let mut pkt = shutdown_packet(false, false, true);
    let mut hdr = Header::read_from_prefix(&pkt).unwrap().0;
    hdr.transaction_id = 0xfe;
    hdr.flags = HeaderFlags::new().with_request(true);
    pkt[..size_of_val(&hdr)].copy_from_slice(hdr.as_bytes());
    let mut pending = Box::pin(channel.handle_host_message(&pkt, &ic));
    assert!(pending.as_mut().now_or_never().is_none());
    with_timeout(driver, notifier.recv())
        .await
        .unwrap()
        .handle_sync(|_| ShutdownResult::Failed(0x8007_0005));
    assert!(pending.as_mut().now_or_never().is_none());
    drop(pending);
    (ic, channel, host, notifier, fillers)
}

// Test: Verify public offer metadata and stop/resume over MemoryBlock rings.
// Expected: Offer opens with no save/restore support, and stop/resume retains
// negotiated versions across consecutive shutdowns without duplicates.
#[async_test]
async fn public_open_run_stop_and_resume_preserve_shutdown_protocol(driver: DefaultDriver) {
    let mut ic = ShutdownGuestIc::new();
    assert_eq!(ic.instance_id(), INSTANCE_ID);
    assert!(matches!(
        ic.offer(&FromZeros::new_zeroed()),
        OfferResponse::Open
    ));
    assert!(ic.supports_save_restore().is_none());
    let (mut task, mut host, mut notifier, _neg) =
        start_negotiated_client(&driver, "shutdown-public-lifecycle").await;
    run_poweroff_and_stop(&driver, &mut task, &mut host, &mut notifier, false).await;
    assert!(task.start());
    run_poweroff_and_stop(&driver, &mut task, &mut host, &mut notifier, true).await;
    task.task_mut().ic.close(0);
}

// IGNORED: Production worker awaits listener RPC in a local future, so stop
// cancellation drops accepted shutdown work instead of preserving its reply.
// Test: Stop the client after accepting a shutdown RPC, complete it while
// stopped, and resume with a negotiation fence.
// Expected: The shutdown reply precedes the fence response without loss.
#[async_test]
#[ignore = "known product bug: stopping shutdown worker drops accepted RPC reply"]
async fn stop_during_accepted_shutdown_preserves_acknowledgment(driver: DefaultDriver) {
    let (mut task, mut host, mut notifier, neg) =
        start_negotiated_client(&driver, "shutdown-accepted-stop").await;
    let pkt = shutdown_packet(false, false, true);
    with_timeout(&driver, host.send(&pkt)).await.unwrap();
    let request = with_timeout(&driver, notifier.recv()).await.unwrap();
    assert!(host.recv(&mut [0; 4096]).now_or_never().is_none());
    stop_with_timeout(&mut task, &driver).await;
    request.handle_sync(|params| {
        assert!(matches!(params.shutdown_type, ShutdownType::PowerOff));
        assert!(params.force);
        ShutdownResult::Ok
    });
    assert!(task.start());
    assert_shutdown_precedes_fence(&driver, &mut task, &mut host, &mut notifier, &neg).await;
}

// IGNORED: Production worker awaits listener RPC in a local future, so
// TaskControl::update_with cancellation drops accepted shutdown work.
// Test: Interrupt an accepted shutdown via update_with, complete the RPC
// inside the update, and fence the resumed run.
// Expected: The shutdown reply precedes the negotiation fence response.
#[async_test]
#[ignore = "known product bug: TaskControl update drops accepted shutdown RPC"]
async fn control_update_preserves_accepted_shutdown_acknowledgment(driver: DefaultDriver) {
    let (mut task, mut host, mut notifier, neg) =
        start_negotiated_client(&driver, "shutdown-accepted-update").await;
    let pkt = shutdown_packet(false, false, true);
    with_timeout(&driver, host.send(&pkt)).await.unwrap();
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
    assert_shutdown_precedes_fence(&driver, &mut task, &mut host, &mut notifier, &neg).await;
}

// IGNORED: Production worker drops a completed response if cancelled while
// waiting for space in the outgoing VMBus ring.
// Test: Cancel a completed shutdown reply when the outgoing ring is full, then
// resume the runner with a new negotiation queued.
// Expected: Fillers stay intact, the frozen reply appears once before the
// fence, and no duplicate RPC is issued.
#[async_test]
#[ignore = "known product bug: cancelling full-ring send drops completed shutdown reply"]
async fn cancelled_full_ring_send_preserves_frozen_reply_without_duplicates(driver: DefaultDriver) {
    let filler = [0xa5; 20];
    let (ic, channel, mut host, mut notifier, fillers) =
        setup_cancelled_full_ring(&driver, &filler).await;
    let neg2 = negotiation(&[FRAMEWORK_VERSION_3], &[SHUTDOWN_VERSION_3_2], false);
    with_timeout(&driver, host.send(&neg2)).await.unwrap();
    let mut task = TaskControl::new(ClientWorker { ic, channel });
    task.insert(&driver, "shutdown-full-send", ());
    assert!(task.start());
    for _ in 0..fillers {
        assert_eq!(receive(&driver, &mut host).await, filler);
    }
    let response = receive(&driver, &mut host).await;
    let fence = receive(&driver, &mut host).await;
    stop_with_timeout(&mut task, &driver).await;
    let expected = Header {
        framework_version: FRAMEWORK_VERSION_1,
        message_version: SHUTDOWN_VERSION_3_1,
        message_type: MessageType::SHUTDOWN,
        transaction_id: 0xfe,
        status: Status(0x8007_0005),
        flags: HeaderFlags::new().with_response(true),
        ..FromZeros::new_zeroed()
    };
    assert_eq!(response, expected.as_bytes());
    let want_fence = negotiation_response([FRAMEWORK_VERSION_3, SHUTDOWN_VERSION_3_2], false);
    assert_eq!(fence, want_fence);
    assert!(host.recv(&mut [0; 4096]).now_or_never().is_none());
    assert!(notifier.recv().now_or_never().is_none());
}
