// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for DMA-backed VMBus channel driver open, revoke, and cleanup.

use super::*;
use crate::driver::OpenParams;
use crate::driver::open_channel;
use std::sync::atomic::AtomicUsize;
use test_with_tracing::test;
use user_driver::DmaClient;
use user_driver_emulated_mock::DeviceTestMemory;

fn offer() -> (
    OfferInfo,
    mesh::Receiver<ChannelRequest>,
    mesh::OneshotSender<()>,
    Arc<AtomicUsize>,
) {
    let (request_send, request_recv) = mesh::channel();
    let (revoke_send, revoke_recv) = mesh::oneshot();
    let signals = Arc::new(AtomicUsize::new(0));
    let signal = signals.clone();
    (
        OfferInfo {
            offer: protocol::OfferChannel {
                channel_id: ChannelId(7),
                ..FromZeros::new_zeroed()
            },
            guest_to_host_interrupt: Interrupt::from_fn(move || {
                signal.fetch_add(1, Ordering::SeqCst);
            }),
            request_send,
            revoke_recv,
        },
        request_recv,
        revoke_send,
        signals,
    )
}

fn params() -> OpenParams {
    OpenParams {
        ring_pages: 4,
        ring_offset_in_pages: 2,
    }
}

fn gpadl(request: ChannelRequest) -> (FailableRpc<GpadlRequest, ()>, u64) {
    let ChannelRequest::Gpadl(rpc) = request else {
        panic!("expected GPADL creation")
    };
    assert_eq!(rpc.input().id.0, (1 << 31) | 7);
    assert_eq!(rpc.input().count, 1);
    assert_eq!(rpc.input().buf.len(), 5);
    assert_eq!(rpc.input().buf[0], 4 * vmbus_ring::PAGE_SIZE as u64);
    // These fixtures use the full four-page DMA half of DeviceTestMemory.
    assert_eq!(&rpc.input().buf[1..], &[0, 1, 2, 3]);
    let gpa = rpc.input().buf[1] * vmbus_ring::PAGE_SIZE as u64;
    (rpc, gpa)
}

async fn finish_close(receiver: &mut mesh::Receiver<ChannelRequest>, close: bool) {
    if close {
        let ChannelRequest::Close(rpc) = receiver.next().await.unwrap() else {
            panic!("expected Close")
        };
        rpc.complete(());
    }
    let ChannelRequest::TeardownGpadl(rpc) = receiver.next().await.unwrap() else {
        panic!("expected GPADL teardown");
    };
    assert_eq!(rpc.input().0, (1 << 31) | 7);
    rpc.complete(());
    assert!(receiver.next().await.is_none());
}

async fn complete_host_open(requests: &mut mesh::Receiver<ChannelRequest>) -> (u64, Event) {
    let (rpc, gpa) = gpadl(requests.next().await.unwrap());
    rpc.complete(Ok(()));
    let ChannelRequest::Open(rpc) = requests.next().await.unwrap() else {
        panic!("expected Open")
    };
    assert_eq!(rpc.input().open_data.ring_gpadl_id.0, (1 << 31) | 7);
    assert_eq!(rpc.input().open_data.ring_offset, 2);
    assert_eq!(rpc.input().open_data.target_vp, Some(0));
    assert!(rpc.input().use_vtl2_connection_id);
    let event = rpc.input().incoming_event.clone().unwrap();
    rpc.complete(Ok(OpenOutput {
        redirected_event_flag: Some(1),
    }));
    (gpa, event)
}

async fn run_open_failure_case(driver: DefaultDriver, fail_gpadl: bool) {
    let memory = DeviceTestMemory::new(8, true, "vmbus-open-failure");
    let dma = memory.dma_client();
    let (offer, mut requests, _revoke, _) = offer();
    let peer = async {
        let (rpc, _) = gpadl(requests.next().await.unwrap());
        if fail_gpadl {
            rpc.fail(anyhow::anyhow!("injected GPADL failure"));
        } else {
            rpc.complete(Ok(()));
            let ChannelRequest::Open(rpc) = requests.next().await.unwrap() else {
                panic!("expected Open")
            };
            rpc.fail(anyhow::anyhow!("injected open failure"));
            finish_close(&mut requests, false).await;
        }
    };
    let (result, ()) = (open_channel(driver, offer, params(), dma.as_ref()), peer)
        .join()
        .await;
    let err = format!("{:#}", result.err().unwrap());
    let expected = if fail_gpadl {
        "injected GPADL failure"
    } else {
        "injected open failure"
    };
    assert!(err.contains(expected), "{err}");
    if fail_gpadl {
        assert!(requests.next().await.is_none());
    }
    assert!(dma.allocate_dma_buffer(4 * vmbus_ring::PAGE_SIZE).is_ok());
}

async fn run_cancelled_open_cleanup(driver: DefaultDriver) {
    let memory = DeviceTestMemory::new(8, true, "vmbus-cancelled-open");
    let dma = memory.dma_client();
    let (offer_info, mut requests, _revoke, _) = offer();
    let mut open = Box::pin(open_channel(
        driver.clone(),
        offer_info,
        params(),
        dma.as_ref(),
    ));
    assert!(open.as_mut().now_or_never().is_none());
    let (rpc, _) = gpadl(requests.next().await.unwrap());
    rpc.complete(Ok(()));
    let ChannelRequest::Open(rpc) = requests.next().await.unwrap() else {
        panic!("expected Open")
    };
    drop(open);
    assert!(dma.allocate_dma_buffer(4 * vmbus_ring::PAGE_SIZE).is_err());
    rpc.complete(Ok(OpenOutput {
        redirected_event_flag: Some(1),
    }));
    let ChannelRequest::Close(rpc) = requests.next().await.unwrap() else {
        panic!("expected Close after cancelled open")
    };
    assert!(dma.allocate_dma_buffer(4 * vmbus_ring::PAGE_SIZE).is_err());
    rpc.complete(());
    let ChannelRequest::TeardownGpadl(rpc) = requests.next().await.unwrap() else {
        panic!("expected GPADL teardown")
    };
    assert_eq!(rpc.input().0, (1 << 31) | 7);
    assert!(dma.allocate_dma_buffer(4 * vmbus_ring::PAGE_SIZE).is_err());
    rpc.complete(());
    assert!(requests.next().await.is_none());
    assert!(dma.allocate_dma_buffer(4 * vmbus_ring::PAGE_SIZE).is_ok());
    let (offer, mut requests, _revoke, _) = offer();
    let (channel, _) = (
        open_channel(driver, offer, params(), dma.as_ref()),
        complete_host_open(&mut requests),
    )
        .join()
        .await;
    drop(channel.unwrap());
    finish_close(&mut requests, true).await;
    assert!(dma.allocate_dma_buffer(4 * vmbus_ring::PAGE_SIZE).is_ok());
}

fn write_inband_payload<M: vmbus_ring::RingMem>(
    channel: &vmbus_channel::RawAsyncChannel<M>,
    payload: [u8; 8],
) {
    let mut outgoing = channel.out_ring.outgoing().unwrap();
    let pkt = vmbus_ring::OutgoingPacket {
        transaction_id: 123,
        size: 8,
        typ: vmbus_ring::OutgoingPacketType::InBandNoCompletion,
    };
    let range = channel.out_ring.write(&mut outgoing, &pkt).unwrap();
    range.write_aligned_full(&channel.out_ring, &[u64::from_ne_bytes(payload)]);
    channel.out_ring.commit_write(&mut outgoing);
}

async fn assert_signals_roundtrip<M: vmbus_ring::RingMem>(
    channel: &vmbus_channel::RawAsyncChannel<M>,
    signals: &AtomicUsize,
    event: &Event,
) {
    channel.signal.signal_remote();
    assert_eq!(signals.load(Ordering::SeqCst), 1);
    assert!(
        poll_fn(|cx| channel.signal.poll_for_signal(cx))
            .now_or_never()
            .is_none()
    );
    event.signal();
    assert!(
        poll_fn(|cx| channel.signal.poll_for_signal(cx))
            .await
            .is_ok()
    );
}

// Test: Open a DMA-backed channel, exchange ring data/signals, then close.
// Expected: Payload reaches guest RAM, signals work, and close frees DMA.
#[async_test]
async fn driver_opens_shared_rings_signals_and_releases_memory_on_close(driver: DefaultDriver) {
    let memory = DeviceTestMemory::new(8, true, "vmbus-channel");
    let dma = memory.dma_client();
    let (offer, mut requests, _revoke, signals) = offer();
    let (channel, (gpa, event)) = (
        open_channel(driver, offer, params(), dma.as_ref()),
        complete_host_open(&mut requests),
    )
        .join()
        .await;
    let channel = channel.unwrap();
    assert!(dma.allocate_dma_buffer(4 * vmbus_ring::PAGE_SIZE).is_err());
    write_inband_payload(&channel, *b"payload!");
    let mut bytes = [0; 8];
    // VMBus in-band packets have a 16-byte wire descriptor.
    let offset = gpa + vmbus_ring::PAGE_SIZE as u64 + 16;
    memory.guest_memory().read_at(offset, &mut bytes).unwrap();
    assert_eq!(&bytes, b"payload!");
    assert_signals_roundtrip(&channel, &signals, &event).await;
    drop(channel);
    finish_close(&mut requests, true).await;
    assert!(dma.allocate_dma_buffer(4 * vmbus_ring::PAGE_SIZE).is_ok());
}

// Test: Revoke an open channel while its consumer waits for a signal.
// Expected: Waiter gets ChannelClosed; teardown skips redundant Close.
#[async_test]
async fn driver_revocation_wakes_waiters_and_tears_down_without_close(driver: DefaultDriver) {
    let memory = DeviceTestMemory::new(8, true, "vmbus-revoke");
    let dma = memory.dma_client();
    let (offer, mut requests, revoke, _) = offer();
    let (channel, _) = (
        open_channel(driver, offer, params(), dma.as_ref()),
        complete_host_open(&mut requests),
    )
        .join()
        .await;
    let channel = channel.unwrap();
    assert!(
        poll_fn(|cx| channel.signal.poll_for_signal(cx))
            .now_or_never()
            .is_none()
    );
    revoke.send(());
    assert!(
        poll_fn(|cx| channel.signal.poll_for_signal(cx))
            .await
            .is_err()
    );
    finish_close(&mut requests, false).await;
    drop(channel);
    assert!(dma.allocate_dma_buffer(4 * vmbus_ring::PAGE_SIZE).is_ok());
}

// Test: Fail GPADL creation or channel open after allocating ring memory.
// Expected: Error returns, created GPADL tears down, and DMA pool frees.
#[async_test]
async fn driver_open_failures_release_dma_and_teardown_only_created_gpadls(driver: DefaultDriver) {
    for fail_gpadl in [true, false] {
        run_open_failure_case(driver.clone(), fail_gpadl).await;
    }
}

// Test: Open a channel when the DMA pool cannot fit the requested pages.
// Expected: Allocation fails before sending any GPADL or open request.
#[async_test]
async fn driver_allocation_failure_does_not_send_host_requests(driver: DefaultDriver) {
    let memory = DeviceTestMemory::new(4, true, "vmbus-small-pool");
    let (offer, mut requests, _revoke, _) = offer();
    let result = open_channel(driver, offer, params(), memory.dma_client().as_ref()).await;
    assert!(result.is_err());
    assert!(requests.next().await.is_none());
}

// Test: Cancel the public open future after GPADL creation and host open.
// Expected: Detached worker holds DMA until Close/teardown complete.
#[async_test]
async fn cancelled_open_keeps_dma_until_host_cleanup_completes(driver: DefaultDriver) {
    run_cancelled_open_cleanup(driver).await;
}
