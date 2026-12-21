// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Lifecycle and GPADL ring tests for [`GuestCrashDevice`].

use super::*;
use guestmem::GuestMemory;
use test_with_tracing::test;
use vmbus_channel::gpadl::GpadlId;
use vmbus_channel::gpadl::GpadlMap;
use vmbus_channel::gpadl_ring::AlignedGpadlView;
use vmbus_ring::IncomingRing;
use vmbus_ring::OutgoingRing;
use vmbus_ring::gparange::MultiPagedRangeBuf;

fn pair_with_pages(
    pages: u64,
) -> (
    GuestMemory,
    RawAsyncChannel<GpadlRingMem>,
    MessagePipe<GpadlRingMem>,
) {
    let memory = GuestMemory::allocate((2 * pages * 4096) as usize);
    let map = GpadlMap::new();
    for (id, first) in [(1, 0), (2, pages)] {
        let range = std::iter::once(pages * 4096)
            .chain(first..first + pages)
            .collect();
        map.add(
            GpadlId(id),
            MultiPagedRangeBuf::from_range_buffer(1, range).unwrap(),
        );
    }
    let make_ring = |id| {
        GpadlRingMem::new(
            AlignedGpadlView::new(map.clone().view().map(GpadlId(id)).unwrap()).unwrap(),
            &memory,
        )
        .unwrap()
    };
    let (host_signals, guest_signals) = connected_async_channels(16384);
    let host = RawAsyncChannel {
        in_ring: IncomingRing::new(make_ring(1)).unwrap(),
        out_ring: OutgoingRing::new(make_ring(2)).unwrap(),
        signal: host_signals.signal,
    };
    let guest = RawAsyncChannel {
        in_ring: IncomingRing::new(make_ring(2)).unwrap(),
        out_ring: OutgoingRing::new(make_ring(1)).unwrap(),
        signal: guest_signals.signal,
    };
    (memory, host, MessagePipe::new(guest).unwrap())
}

struct PublicWorker {
    device: GuestCrashDevice,
    channel: GuestCrashChannel,
}

impl AsyncRun<()> for PublicWorker {
    async fn run(&mut self, stop: &mut StopTask<'_>, _: &mut ()) -> Result<(), Cancelled> {
        self.device.run(stop, &mut self.channel).await
    }
}

struct ErrorWorker<M: RingMem> {
    worker: Worker<M>,
    ended: Option<mesh::OneshotSender<bool>>,
}

impl<M: RingMem + Unpin + Sync + 'static> AsyncRun<()> for ErrorWorker<M> {
    async fn run(&mut self, stop: &mut StopTask<'_>, _: &mut ()) -> Result<(), Cancelled> {
        let result = self.worker.run(stop, &mut ()).await;
        if let Some(ended) = self.ended.take() {
            ended.send(result.is_ok());
        }
        result
    }
}

fn start_public_worker(
    driver: &DefaultDriver,
    name: &'static str,
    max_dump_size: u64,
    pages: u64,
) -> (
    TaskControl<PublicWorker, ()>,
    MessagePipe<GpadlRingMem>,
    DumpRequests,
) {
    let (sender, requests) = mesh::channel();
    let mut device = GuestCrashDevice::new(sender, max_dump_size);
    let (memory, host, guest) = pair_with_pages(pages);
    let channel = device.open(host, memory).unwrap();
    let mut task = TaskControl::new(PublicWorker { device, channel });
    task.insert(driver, name, ());
    assert!(task.start());
    (task, guest, requests)
}

async fn run_public_dump(
    guest: &mut MessagePipe<GpadlRingMem>,
    requests: &mut DumpRequests,
    activity: Guid,
    offset: u64,
    payload: &[u8],
    backing: &[u8],
    driver: &DefaultDriver,
) -> File {
    guest
        .try_send(header(crash::MessageType::REQUEST_NIX_DUMP_START_V1, activity).as_bytes())
        .unwrap();
    let (mut done, response) = with_timeout(driver, requests.next()).await.unwrap().split();
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(backing).unwrap();
    response.complete(Ok(file.try_clone().unwrap()));
    let expected = crash::DumpStartResponseV1 {
        header: header(crash::MessageType::RESPONSE_NIX_DUMP_START_V1, activity),
        status: 0,
    };
    assert_eq!(receive(guest, driver).await, expected.as_bytes());
    assert!((&mut done).now_or_never().is_none());
    let write = crash::DumpWriteRequestV1 {
        header: header(crash::MessageType::REQUEST_NIX_DUMP_WRITE_V1, activity),
        offset,
        size: payload.len() as u32,
    };
    guest.try_send(write.as_bytes()).unwrap();
    guest.try_send(payload).unwrap();
    guest
        .try_send(header(crash::MessageType::REQUEST_NIX_DUMP_COMPLETE_V1, activity).as_bytes())
        .unwrap();
    with_timeout(driver, done).await.unwrap();
    file
}

async fn assert_truncated_write_rejected(request_bytes: &[u8], driver: &DefaultDriver) {
    let (mut worker, mut guest, mut requests) = setup_worker();
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(b"unchanged backing").unwrap();
    let done = open_dump(
        &mut worker,
        &mut guest,
        &mut requests,
        file.try_clone().unwrap(),
        driver,
    )
    .await;
    guest.try_send(request_bytes).unwrap();
    assert_eq!(
        advance(&mut worker, driver).await.unwrap_err().to_string(),
        "truncated message"
    );
    assert_eq!(read_all(&mut file), b"unchanged backing");
    assert!(done.now_or_never().is_none());
    assert!(requests.next().now_or_never().is_none());
    assert!(guest.recv(&mut [0; 256]).now_or_never().is_none());
}

// Test: Send an unknown message to an active processing loop.
// Expected: The worker exits cleanly without reply or file RPC and stops.
#[async_test]
async fn protocol_failure_terminates_worker_without_file_or_reply(driver: DefaultDriver) {
    let (worker, mut guest, mut requests) = setup_worker();
    let (ended, finished) = mesh::oneshot();
    let mut task = TaskControl::new(ErrorWorker {
        worker,
        ended: Some(ended),
    });
    task.insert(&driver, "crash-error-exit", ());
    assert!(task.start());
    guest
        .try_send(header(crash::MessageType(u64::MAX), Guid::ZERO).as_bytes())
        .unwrap();
    assert!(with_timeout(&driver, finished).await.unwrap());
    assert!(!with_timeout(&driver, task.stop()).await);
    assert!(requests.next().now_or_never().is_none());
    assert!(guest.recv(&mut [0; 256]).now_or_never().is_none());
}

// Test: Inspect the advertised VMBus offer and save/restore support.
// Expected: Offer uses the crash GUID in message pipe mode without save.
#[test]
fn offer_metadata_uses_crash_pipe_without_save_restore() {
    let (send, _requests) = mesh::channel();
    let mut device = GuestCrashDevice::new(send, 64);
    let offer = device.offer();
    assert_eq!(offer.interface_name, "guest_crash");
    assert_eq!(offer.instance_id, CRASHDUMP_GUID);
    assert_eq!(offer.interface_id, CRASHDUMP_GUID);
    assert!(matches!(
        offer.channel_type,
        vmbus_channel::bus::ChannelType::Pipe {
            message_mode: true,
            ..
        }
    ));
    assert!(device.supports_save_restore().is_none());
}

// Test: Transfer an exact 64-byte dump over guest-memory GPADL rings.
// Expected: Full payload reaches the host file once and completes cleanly.
#[async_test]
async fn public_gpadl_worker_transfers_exact_boundary_dump(driver: DefaultDriver) {
    let (mut task, mut guest, mut requests) = start_public_worker(&driver, "crash-public", 64, 5);
    let bytes: Vec<u8> = (0..64).map(|value| value ^ 0x91).collect();
    let mut file = run_public_dump(
        &mut guest,
        &mut requests,
        Guid::from_slice(&[0x31; 16]),
        0,
        &bytes,
        b"",
        &driver,
    )
    .await;
    stop_with_timeout(&mut task, &driver).await;
    assert_eq!(read_all(&mut file), bytes);
    assert_eq!(file.metadata().unwrap().len(), 64);
    assert!(requests.next().now_or_never().is_none());
}

// Test: Send truncated headers and wrong-state message types while idle.
// Expected: Each returns its specific error without reply or file RPC.
#[async_test]
async fn malformed_headers_and_wrong_state_idle_requests_rejected(driver: DefaultDriver) {
    let cases = (0..size_of::<crash::Header>())
        .map(|len| (vec![0; len], "truncated message"))
        .chain(
            [
                crash::MessageType(u64::MAX),
                crash::MessageType::REQUEST_NIX_DUMP_WRITE_V1,
                crash::MessageType::REQUEST_NIX_DUMP_COMPLETE_V1,
                crash::MessageType::REQUEST_GET_WINDOWS_DUMP_CONFIG_V1,
            ]
            .map(|kind| {
                (
                    header(kind, Guid::ZERO).as_bytes().to_vec(),
                    "invalid message type",
                )
            }),
        );
    for (message, expected) in cases {
        let (mut worker, mut guest, mut requests) = setup_worker();
        guest.try_send(&message).unwrap();
        let err = advance(&mut worker, &driver).await.unwrap_err().to_string();
        assert!(err.contains(expected), "unexpected error: {err}");
        assert!(requests.next().now_or_never().is_none());
        assert!(guest.recv(&mut [0; 256]).now_or_never().is_none());
    }
}

// Test: Send truncated write and capabilities requests during an active dump.
// Expected: Both fail with specific errors while preserving file contents.
#[async_test]
async fn wrong_state_and_truncated_requests_during_dump_rejected(driver: DefaultDriver) {
    let (mut worker, mut guest, mut requests) = setup_worker();
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(b"original").unwrap();
    let done = open_dump(
        &mut worker,
        &mut guest,
        &mut requests,
        file.try_clone().unwrap(),
        &driver,
    )
    .await;
    for (kind, expected) in [
        (
            crash::MessageType::REQUEST_NIX_DUMP_WRITE_V1,
            "truncated message",
        ),
        (
            crash::MessageType::REQUEST_GET_CAPABILITIES_V1,
            "invalid message type",
        ),
    ] {
        guest.try_send(header(kind, Guid::ZERO).as_bytes()).unwrap();
        let err = advance(&mut worker, &driver).await.unwrap_err().to_string();
        assert!(err.contains(expected), "unexpected error: {err}");
    }
    assert!(done.now_or_never().is_none());
    assert_eq!(read_all(&mut file), b"original");
}

fn expected_filled_dump(size: usize, fill: u8, offset: u64, payload: &[u8]) -> Vec<u8> {
    let mut expected = vec![fill; size];
    let start = offset as usize;
    expected[start..start + payload.len()].copy_from_slice(payload);
    expected
}

fn max_dump_pattern() -> Vec<u8> {
    (0..crash::MAX_DUMP_PAYLOAD_SIZE)
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
        .collect()
}

async fn run_filled_dump(
    guest: &mut MessagePipe<GpadlRingMem>,
    requests: &mut DumpRequests,
    spec: (Guid, u64, &[u8], u8, usize),
    driver: &DefaultDriver,
) -> (File, Vec<u8>) {
    let (id, offset, payload, fill, size) = spec;
    let backing = vec![fill; size];
    let file = run_public_dump(guest, requests, id, offset, payload, &backing, driver).await;
    (file, expected_filled_dump(size, fill, offset, payload))
}

// Test: Complete a 16-KiB dump followed by a second dump on one GPADL ring.
// Expected: Max payload is intact, offsets preserve backing bytes, and both
// files stay independent with no extra RPCs or write replies.
#[async_test]
async fn maximum_payload_then_fresh_dump_preserve_independent_files(driver: DefaultDriver) {
    let max = crash::MAX_DUMP_PAYLOAD_SIZE + 7;
    let (mut task, mut guest, mut requests) =
        start_public_worker(&driver, "crash-repeated", max as u64, 9);
    let first = max_dump_pattern();
    let cases = [
        (Guid::from_slice(&[0x41; 16]), 7, first.as_slice(), 0xcc),
        (Guid::from_slice(&[0x92; 16]), 3, b"second\0dump", 0x5a),
    ];
    let mut files = Vec::new();
    for (id, offset, payload, fill) in cases {
        let entry = run_filled_dump(
            &mut guest,
            &mut requests,
            (id, offset, payload, fill, max),
            &driver,
        )
        .await;
        files.push(entry);
        for (f, exp) in &mut files {
            assert_eq!(&read_all(f), exp);
        }
        assert!(requests.next().now_or_never().is_none());
        assert!(guest.recv(&mut [0; 256]).now_or_never().is_none());
    }
    stop_with_timeout(&mut task, &driver).await;
}

// Test: Submit every incomplete write structure after accepting a dump.
// Expected: Truncation preserves file bytes without reply, RPC, or completion.
#[async_test]
async fn every_truncated_write_preserves_accepted_dump(driver: DefaultDriver) {
    let request = crash::DumpWriteRequestV1 {
        header: header(
            crash::MessageType::REQUEST_NIX_DUMP_WRITE_V1,
            Guid::from_slice(&[0x31; 16]),
        ),
        offset: 2,
        size: 4,
    };
    for length in size_of::<crash::Header>()..size_of::<crash::DumpWriteRequestV1>() {
        assert_truncated_write_rejected(&request.as_bytes()[..length], &driver).await;
    }
}
