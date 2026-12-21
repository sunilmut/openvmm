// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Error-path tests for [`GuestCrashDevice`].

use super::*;
use test_with_tracing::test;

async fn start_failed_open(
    worker: &mut Worker<vmbus_ring::FlatRingMem>,
    guest: &mut MessagePipe<vmbus_ring::FlatRingMem>,
    requests: &mut DumpRequests,
    activity: Guid,
    driver: &DefaultDriver,
) -> mesh::OneshotReceiver<()> {
    guest
        .try_send(header(crash::MessageType::REQUEST_NIX_DUMP_START_V1, activity).as_bytes())
        .unwrap();
    advance(worker, driver).await.unwrap();
    let (done, response) = requests.next().await.unwrap().split();
    response.complete(Err(mesh::error::RemoteError::new(anyhow!(
        "dump file denied"
    ))));
    advance(worker, driver).await.unwrap();
    done
}

async fn assert_rejected_write(
    offset: u64,
    declared: u32,
    payload: &[u8],
    expected_err: &str,
    driver: &DefaultDriver,
) {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(b"original bytes").unwrap();
    let (mut worker, mut guest, mut requests) = setup_worker();
    let done = open_dump(
        &mut worker,
        &mut guest,
        &mut requests,
        file.try_clone().unwrap(),
        driver,
    )
    .await;
    let write = crash::DumpWriteRequestV1 {
        header: header(
            crash::MessageType::REQUEST_NIX_DUMP_WRITE_V1,
            Guid::from_slice(&[0x31; 16]),
        ),
        offset,
        size: declared,
    };
    guest.try_send(write.as_bytes()).unwrap();
    advance(&mut worker, driver).await.unwrap();
    guest.try_send(payload).unwrap();
    let err = advance(&mut worker, driver).await.unwrap_err().to_string();
    assert!(err.contains(expected_err), "unexpected error: {err}");
    assert_eq!(read_all(&mut file), b"original bytes");
    assert!(done.now_or_never().is_none());
    assert!(requests.next().now_or_never().is_none());
    assert!(guest.recv(&mut [0; 256]).now_or_never().is_none());
}

// Test: Fail the host file-open RPC, then send a write request.
// Expected: Start and write replies carry status -1 with original activity ID
// and the host completion receiver drops without signaling success.
#[async_test]
async fn open_failure_returns_negative_status_on_start_and_write(driver: DefaultDriver) {
    let (mut worker, mut guest, mut requests) = setup_worker();
    let activity = Guid::from_slice(&[0x31; 16]);
    let done = start_failed_open(&mut worker, &mut guest, &mut requests, activity, &driver).await;
    let start_reply = crash::DumpStartResponseV1 {
        header: header(crash::MessageType::RESPONSE_NIX_DUMP_START_V1, activity),
        status: -1,
    };
    assert_eq!(receive(&mut guest, &driver).await, start_reply.as_bytes());
    assert!(done.await.is_err());
    let write_kind = crash::MessageType::REQUEST_NIX_DUMP_WRITE_V1;
    send_hdr(&mut guest, write_kind, Guid::from_slice(&[0x91; 16]));
    advance(&mut worker, &driver).await.unwrap();
    let write_reply = crash::DumpWriteResponseV1 {
        header: header(crash::MessageType::RESPONSE_NIX_DUMP_WRITE_V1, activity),
        status: -1,
    };
    assert_eq!(receive(&mut guest, &driver).await, write_reply.as_bytes());
    assert!(requests.next().now_or_never().is_none());
}

// Test: Send complete then capabilities after a failed dump open RPC.
// Expected: Complete emits no reply or second RPC, and capabilities fails.
#[async_test]
async fn open_failure_complete_does_not_reopen_or_accept_caps(driver: DefaultDriver) {
    let (mut worker, mut guest, mut requests) = setup_worker();
    let activity = Guid::from_slice(&[0x31; 16]);
    let done = start_failed_open(&mut worker, &mut guest, &mut requests, activity, &driver).await;
    let _ = receive(&mut guest, &driver).await;
    assert!(done.await.is_err());
    let complete = crash::MessageType::REQUEST_NIX_DUMP_COMPLETE_V1;
    send_hdr(&mut guest, complete, activity);
    advance(&mut worker, &driver).await.unwrap();
    assert!(requests.next().now_or_never().is_none());
    assert!(guest.recv(&mut [0; 256]).now_or_never().is_none());
    let caps = crash::MessageType::REQUEST_GET_CAPABILITIES_V1;
    send_hdr(&mut guest, caps, activity);
    let err = advance(&mut worker, &driver).await.unwrap_err().to_string();
    assert!(err.contains("invalid message type"), "unexpected: {err}");
}

// Test: Accept a dump on a read-only file and attempt a payload write.
// Expected: File contents stay unchanged, response has status -1 and original
// activity ID, and the host completion receiver closes without success.
#[async_test]
async fn file_write_failure_returns_error_and_preserves_backing(driver: DefaultDriver) {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"original bytes").unwrap();
    let (mut worker, mut guest, mut requests) = setup_worker();
    let done = open_dump(
        &mut worker,
        &mut guest,
        &mut requests,
        File::open(file.path()).unwrap(),
        &driver,
    )
    .await;
    let activity = Guid::from_slice(&[0x31; 16]);
    send_write_chunk(&mut worker, &mut guest, activity, 0, b"new!", &driver).await;
    let expected = crash::DumpWriteResponseV1 {
        header: header(crash::MessageType::RESPONSE_NIX_DUMP_WRITE_V1, activity),
        status: -1,
    };
    assert_eq!(receive(&mut guest, &driver).await, expected.as_bytes());
    assert_eq!(std::fs::read(file.path()).unwrap(), b"original bytes");
    assert!(done.await.is_err());
}

// Test: Send mismatched payload sizes, out-of-range offsets, and u64::MAX.
// Expected: Specific size/range errors are returned without file mutation,
// completion signal, extra RPCs, or guest replies.
#[async_test]
async fn payload_size_and_range_rejection_preserve_file_bytes(driver: DefaultDriver) {
    for (offset, declared, payload, expected) in [
        (0, 4, b"bad".as_slice(), "size mismatch"),
        (0, 4, b"extra".as_slice(), "size mismatch"),
        (61, 4, b"four".as_slice(), "dump file out of range"),
        (64, 1, b"x".as_slice(), "dump file out of range"),
        (65, 1, b"x".as_slice(), "dump file out of range"),
        (u64::MAX, 4, b"four".as_slice(), "dump file out of range"),
    ] {
        assert_rejected_write(offset, declared, payload, expected, &driver).await;
    }
}
