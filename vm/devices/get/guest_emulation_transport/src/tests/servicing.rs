// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Servicing save/restore chunking, lifecycle, and crash-notification tests.

use super::wire::Host;
use super::wire::setup;
use crate::api::GuestSaveRequest;
use crate::error::SaveRestoreOperationFailure;
use futures_concurrency::future::Join;
use get_protocol as p;
use pal_async::DefaultDriver;
use pal_async::async_test;
use test_with_tracing::test;
use zerocopy::IntoBytes;

async fn request_save(saves: &mut mesh::Receiver<GuestSaveRequest>, host: &mut Host) {
    let notif = p::SaveGuestVtl2StateNotification {
        message_header: p::HeaderGeneric::new(p::GuestNotifications::SAVE_GUEST_VTL2_STATE),
        correlation_id: guid::Guid::ZERO,
        capabilities_flags: p::SaveGuestVtl2StateFlags::new().with_enable_mana_keepalive(true),
        timeout_hint_secs: 17,
    };
    host.send(notif.as_bytes()).await;
    let save = saves.recv().await.unwrap();
    assert_eq!(save.correlation_id, guid::Guid::ZERO);
    assert_eq!(save.timeout_hint, std::time::Duration::from_secs(17));
    assert!(save.capabilities_flags.enable_mana_keepalive());
    assert!(!save.capabilities_flags.enable_nvme_keepalive());
}

async fn send_restore_chunks(host: &mut Host, chunks: &[(&[u8], p::GuestVtl2SaveRestoreStatus)]) {
    let req = p::RestoreGuestVtl2StateRequest::new(p::GuestVtl2SaveRestoreStatus::REQUEST_DATA);
    host.expect(req.as_bytes()).await;
    for &(bytes, status) in chunks {
        let hdr = p::RestoreGuestVtl2StateResponse::new(bytes.len() as u32, status);
        host.send(&[hdr.as_bytes(), bytes].concat()).await;
    }
}

async fn serve_chunked_save(host: &mut Host, data: &[u8], accepted: bool) {
    let more = p::SaveGuestVtl2StateRequest::new(p::GuestVtl2SaveRestoreStatus::MORE_DATA);
    host.expect(&[more.as_bytes(), &data[..p::MAX_PAYLOAD_SIZE]].concat())
        .await;
    let done = p::SaveGuestVtl2StateRequest::new(p::GuestVtl2SaveRestoreStatus::SUCCESS);
    host.expect(&[done.as_bytes(), &data[p::MAX_PAYLOAD_SIZE..]].concat())
        .await;
    let status = if accepted {
        p::GuestVtl2SaveRestoreStatus::SUCCESS
    } else {
        p::GuestVtl2SaveRestoreStatus::FAILURE
    };
    host.send(p::SaveGuestVtl2StateResponse::new(status).as_bytes())
        .await;
}

// Test: Save multi-packet state with accepted and rejected host completions.
// Expected: Chunks are ordered and final host status reaches the caller.
#[async_test]
async fn servicing_save_chunks_and_propagates_final_host_status(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let mut saves = client.take_save_request_recv().await.unwrap();
    let data: Vec<u8> = (0..p::MAX_PAYLOAD_SIZE + 17)
        .map(|i| (i % 251) as u8)
        .collect();
    for accepted in [true, false] {
        request_save(&mut saves, &mut host).await;
        let peer = serve_chunked_save(&mut host, &data, accepted);
        let (result, ()) = (client.send_servicing_state(data.clone()), peer)
            .join()
            .await;
        if accepted {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(SaveRestoreOperationFailure { .. })));
        }
    }
}

// Test: Report a local save failure without a host acknowledgement.
// Expected: Failure packet reaches host and call completes immediately.
#[async_test]
async fn servicing_failure_is_sent_without_waiting_for_host_response(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let mut saves = client.take_save_request_recv().await.unwrap();
    request_save(&mut saves, &mut host).await;
    client.send_servicing_failure("cannot save").await.unwrap();
    let fail = p::SaveGuestVtl2StateRequest::new(p::GuestVtl2SaveRestoreStatus::FAILURE);
    host.expect(fail.as_bytes()).await;
}

async fn run_restore(
    client: &crate::GuestEmulationTransportClient,
    host: &mut Host,
    chunks: &[(&[u8], p::GuestVtl2SaveRestoreStatus)],
) -> Result<Vec<u8>, SaveRestoreOperationFailure> {
    (
        client.get_saved_state_from_host(),
        send_restore_chunks(host, chunks),
    )
        .join()
        .await
        .0
}

// Test: Restore multi-packet state, fail a partial restore, then retry fresh.
// Expected: Success concatenates chunks; failure drops partial bytes safely.
#[async_test]
async fn servicing_restore_reassembles_data_and_rejects_host_failure(driver: DefaultDriver) {
    use p::GuestVtl2SaveRestoreStatus as Status;
    let (client, mut host, _task) = setup(&driver).await;
    let ok = [
        (b"saved".as_slice(), Status::MORE_DATA),
        (b"-state", Status::SUCCESS),
    ];
    assert_eq!(
        run_restore(&client, &mut host, &ok).await.unwrap(),
        b"saved-state"
    );
    let bad = [
        (b"partial".as_slice(), Status::MORE_DATA),
        (b"", Status::FAILURE),
    ];
    let err = run_restore(&client, &mut host, &bad).await;
    assert!(matches!(err, Err(SaveRestoreOperationFailure { .. })));
    let fresh = [(b"fresh".as_slice(), Status::SUCCESS)];
    assert_eq!(
        run_restore(&client, &mut host, &fresh).await.unwrap(),
        b"fresh"
    );
}

async fn serve_saved_chunks(host: &mut Host, saved: &[u8]) {
    host.expect(&[1, 2, 21, 0, 3, 0]).await;
    let chunks: Vec<_> = saved.chunks(p::MAX_PAYLOAD_SIZE).collect();
    for (idx, bytes) in chunks.iter().enumerate() {
        let status = if idx + 1 == chunks.len() {
            p::GuestVtl2SaveRestoreStatus::SUCCESS
        } else {
            p::GuestVtl2SaveRestoreStatus::MORE_DATA
        };
        let hdr = p::RestoreGuestVtl2StateResponse::new(bytes.len() as u32, status);
        host.send(&[hdr.as_bytes(), bytes].concat()).await;
    }
}

async fn save_state_via_ged(driver: DefaultDriver, data: Vec<u8>) -> Vec<u8> {
    let mut get =
        super::new_transport_pair(driver, None, p::ProtocolVersion::NICKEL_REV2, None, None).await;
    let mut saves = get.client.take_save_request_recv().await.unwrap();
    let guest = async {
        let save = saves.recv().await.unwrap();
        assert_eq!(save.correlation_id, guid::Guid::ZERO);
        assert_eq!(save.timeout_hint, std::time::Duration::from_secs(60));
        assert!(!save.capabilities_flags.enable_nvme_keepalive());
        assert!(!save.capabilities_flags.enable_mana_keepalive());
        get.client.send_servicing_state(data).await.unwrap();
    };
    (get.test_ged_client.test_save_guest_vtl2_state(), guest)
        .join()
        .await;
    get.client.get_saved_state_from_host().await.unwrap()
}

// Test: Service a real GED save and restore the saved bytes on a fresh GET.
// Expected: Multi-packet state round-trips cleanly and reports restore OK.
#[async_test]
async fn host_requested_save_round_trips_state_to_a_fresh_transport(driver: DefaultDriver) {
    let data: Vec<u8> = (0..p::MAX_PAYLOAD_SIZE + 517)
        .map(|i| (i % 241) as u8)
        .collect();
    let saved = save_state_via_ged(driver.clone(), data.clone()).await;
    assert_eq!(saved, data);
    let (client, mut host, _task) = setup(&driver).await;
    let (restored, ()) = (
        client.get_saved_state_from_host(),
        serve_saved_chunks(&mut host, &saved),
    )
        .join()
        .await;
    assert_eq!(restored.unwrap(), data);
    client.report_restore_result_to_host(true).await;
    let ok = p::RestoreGuestVtl2StateHostNotification::new(p::GuestVtl2SaveRestoreStatus::SUCCESS);
    host.expect(ok.as_bytes()).await;
}

// Test: Notify host of restore status, VTL0 start completion, and power ops.
// Expected: Each operation sends its exact wire packet without blocking.
#[async_test]
async fn lifecycle_notifications_retain_status_and_power_action(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    for (success, status) in [
        (true, p::GuestVtl2SaveRestoreStatus::SUCCESS),
        (false, p::GuestVtl2SaveRestoreStatus::FAILURE),
    ] {
        client.report_restore_result_to_host(success).await;
        host.expect(p::RestoreGuestVtl2StateHostNotification::new(status).as_bytes())
            .await;
    }
    client.complete_start_vtl0(None).await;
    host.expect(p::StartVtl0CompleteNotification::new(p::StartVtl0Status::SUCCESS, 0).as_bytes())
        .await;
    client.send_hibernate();
    host.expect(p::PowerOffNotification::new(true).as_bytes())
        .await;
    client.send_power_off();
    host.expect(p::PowerOffNotification::new(false).as_bytes())
        .await;
    client.send_reset();
    host.expect(p::ResetNotification::new().as_bytes()).await;
}

// Test: Send fatal event log, VTL crash, and triple fault with register state.
// Expected: Flush finishes after fatal log; crash packets keep full payloads.
#[async_test]
async fn fatal_events_flush_and_crash_notifications_preserve_payloads(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    client.event_log_fatal(p::EventLogId::BOOT_FAILURE).await;
    host.expect(p::EventLogNotification::new(p::EventLogId::BOOT_FAILURE).as_bytes())
        .await;
    client.notify_of_vtl_crash(3, 2, 0x55, [1, 2, 3, 4, 5]);
    host.expect(p::VtlCrashNotification::new(3, 2, 0x55, [1, 2, 3, 4, 5]).as_bytes())
        .await;
    let registers = vec![
        p::RegisterState {
            name: 7,
            value: [0x12; 16],
        },
        p::RegisterState {
            name: 8,
            value: [0x34; 16],
        },
    ];
    let hdr = p::TripleFaultNotification::new(9, p::TripleFaultType::UNRECOVERABLE_EXCEPTION, 2);
    let expected = [hdr.as_bytes(), registers.as_bytes()].concat();
    client.triple_fault(9, p::TripleFaultType::UNRECOVERABLE_EXCEPTION, registers);
    host.expect(&expected).await;
}
