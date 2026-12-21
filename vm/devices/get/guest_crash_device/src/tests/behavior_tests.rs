// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Protocol behavior tests for [`GuestCrashDevice`].

use super::*;
use test_with_tracing::test;

mod error_tests;
mod lifecycle_tests;

type DumpRequests = mesh::Receiver<FailableRpc<mesh::OneshotReceiver<()>, File>>;

fn setup_worker() -> (
    Worker<vmbus_ring::FlatRingMem>,
    MessagePipe<vmbus_ring::FlatRingMem>,
    DumpRequests,
) {
    let (host, guest) = connected_async_channels(16384);
    let guest = MessagePipe::new(guest).unwrap();
    let (send, requests) = mesh::channel();
    (worker(host, send), guest, requests)
}

fn read_all(file: &mut File) -> Vec<u8> {
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

async fn advance<M: RingMem + Unpin>(
    worker: &mut Worker<M>,
    driver: &DefaultDriver,
) -> anyhow::Result<()> {
    let mut buffer = vec![0; crash::MAX_DUMP_PAYLOAD_SIZE];
    with_timeout(
        driver,
        worker
            .device
            .process_message(&mut worker.channel, &mut buffer),
    )
    .await
}

async fn open_dump<M: RingMem + Unpin>(
    worker: &mut Worker<M>,
    guest: &mut MessagePipe<M>,
    requests: &mut DumpRequests,
    file: File,
    driver: &DefaultDriver,
) -> mesh::OneshotReceiver<()> {
    let activity = Guid::from_slice(&[0x31; 16]);
    guest
        .try_send(header(crash::MessageType::REQUEST_NIX_DUMP_START_V1, activity).as_bytes())
        .unwrap();
    advance(worker, driver).await.unwrap();
    let (done, response) = requests.next().await.unwrap().split();
    response.complete(Ok(file));
    advance(worker, driver).await.unwrap();
    let expected = crash::DumpStartResponseV1 {
        header: header(crash::MessageType::RESPONSE_NIX_DUMP_START_V1, activity),
        status: 0,
    };
    assert_eq!(receive(guest, driver).await, expected.as_bytes());
    done
}

async fn send_write_chunk<M: RingMem + Unpin>(
    worker: &mut Worker<M>,
    guest: &mut MessagePipe<M>,
    activity: Guid,
    offset: u64,
    bytes: &[u8],
    driver: &DefaultDriver,
) {
    let write = crash::DumpWriteRequestV1 {
        header: header(crash::MessageType::REQUEST_NIX_DUMP_WRITE_V1, activity),
        offset,
        size: bytes.len() as u32,
    };
    guest.try_send(write.as_bytes()).unwrap();
    advance(worker, driver).await.unwrap();
    guest.try_send(bytes).unwrap();
    advance(worker, driver).await.unwrap();
}

// Test: Exchange capability and dump-config requests on one message ring.
// Expected: Replies preserve each activity ID, Linux capability bit, ELF type,
// and 64-byte limit without issuing a file RPC.
#[async_test]
async fn configuration_replies_preserve_exact_wire_contracts(driver: DefaultDriver) {
    let (mut worker, mut guest, mut requests) = setup_worker();
    let caps_id = Guid::from_slice(&[0x91; 16]);
    guest
        .try_send(header(crash::MessageType::REQUEST_GET_CAPABILITIES_V1, caps_id).as_bytes())
        .unwrap();
    advance(&mut worker, &driver).await.unwrap();
    let expected_caps = crash::DumpCapabilitiesResponseV1 {
        header: header(crash::MessageType::RESPONSE_GET_CAPABILITIES_V1, caps_id),
        capabilities: crash::Capabilities::new().with_linux_config_v1(true),
    };
    assert_eq!(receive(&mut guest, &driver).await, expected_caps.as_bytes());
    let cfg_id = Guid::from_slice(&[0x82; 16]);
    guest
        .try_send(header(crash::MessageType::REQUEST_GET_NIX_DUMP_CONFIG_V1, cfg_id).as_bytes())
        .unwrap();
    advance(&mut worker, &driver).await.unwrap();
    let expected_cfg = crash::DumpConfigResponseV1 {
        header: header(crash::MessageType::RESPONSE_GET_NIX_DUMP_CONFIG_V1, cfg_id),
        config: crash::ConfigV1 {
            max_dump_size: 64,
            dump_type: crash::DumpType::ELF,
        },
    };
    assert_eq!(receive(&mut guest, &driver).await, expected_cfg.as_bytes());
    assert!(requests.next().now_or_never().is_none());
}

// Test: Recover the request sender and size limit via into_inner.
// Expected: into_inner returns the configured limit and a live RPC channel.
#[async_test]
async fn into_inner_recovers_live_sender_and_configured_limit(_driver: DefaultDriver) {
    let (worker, _guest, mut requests) = setup_worker();
    let (sender, maximum) = worker.device.into_inner();
    assert_eq!(maximum, 64);
    let (done, notification) = mesh::oneshot();
    let response = sender.call_failable(|value| value, notification);
    let (notification, request) = requests.next().await.unwrap().split();
    request.complete(Ok(tempfile::tempfile().unwrap()));
    assert_eq!(response.await.unwrap().metadata().unwrap().len(), 0);
    done.send(());
    notification.await.unwrap();
}

fn send_hdr<M: RingMem>(guest: &mut MessagePipe<M>, kind: crash::MessageType, activity: Guid) {
    guest.try_send(header(kind, activity).as_bytes()).unwrap();
}

const NONSEQ_CHUNKS: [(u64, &[u8]); 4] = [
    (60, &[0x81, 0, 0xff, 0x27]),
    (0, b"abcdefgh"),
    (3, b"XY"),
    (16, b"mid\0"),
];

// Test: Write dump chunks out of order with partial overwrites and gaps.
// Expected: Explicit offsets set final file bytes without disturbing gaps, and
// completion fires only after REQUEST_NIX_DUMP_COMPLETE_V1.
#[async_test]
async fn nonsequential_dump_chunks_preserve_offsets_overwrites_and_gaps(driver: DefaultDriver) {
    let (mut worker, mut guest, mut requests) = setup_worker();
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&[0xcc; 64]).unwrap();
    let cloned = file.try_clone().unwrap();
    let mut done = open_dump(&mut worker, &mut guest, &mut requests, cloned, &driver).await;
    let activity = Guid::from_slice(&[0x31; 16]);
    for (offset, bytes) in NONSEQ_CHUNKS {
        send_write_chunk(&mut worker, &mut guest, activity, offset, bytes, &driver).await;
        assert!((&mut done).now_or_never().is_none());
    }
    let complete = crash::MessageType::REQUEST_NIX_DUMP_COMPLETE_V1;
    send_hdr(&mut guest, complete, activity);
    advance(&mut worker, &driver).await.unwrap();
    done.await.unwrap();
    let mut expected = vec![0xcc; 64];
    expected[0..8].copy_from_slice(b"abcXYfgh");
    expected[16..20].copy_from_slice(b"mid\0");
    expected[60..64].copy_from_slice(&[0x81, 0, 0xff, 0x27]);
    assert_eq!(read_all(&mut file), expected);
    assert!(requests.next().now_or_never().is_none());
}
