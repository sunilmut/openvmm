// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::wire::Host;
use super::wire::setup;
use crate::api::GuestSaveRequest;
use futures_concurrency::future::Join;
use get_protocol as p;
use pal_async::DefaultDriver;
use pal_async::async_test;
use test_with_tracing::test;
use zerocopy::IntoBytes;

async fn request_save(saves: &mut mesh::Receiver<GuestSaveRequest>, host: &mut Host) {
    host.send(
        p::SaveGuestVtl2StateNotification {
            message_header: p::HeaderGeneric::new(p::GuestNotifications::SAVE_GUEST_VTL2_STATE),
            correlation_id: guid::Guid::ZERO,
            capabilities_flags: p::SaveGuestVtl2StateFlags::new().with_enable_mana_keepalive(true),
            timeout_hint_secs: 17,
        }
        .as_bytes(),
    )
    .await;
    let save = saves.recv().await.unwrap();
    assert_eq!(save.correlation_id, guid::Guid::ZERO);
    assert_eq!(save.timeout_hint, std::time::Duration::from_secs(17));
    assert!(save.capabilities_flags.enable_mana_keepalive());
    assert!(!save.capabilities_flags.enable_nvme_keepalive());
}

// Test: Save state that spans multiple packets, with accepted and rejected completion.
// Expected: Chunk payloads are complete and ordered, only the last chunk is
//       marked successful, and the host's final status reaches the caller.
#[async_test]
async fn servicing_save_chunks_and_propagates_final_host_status(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let mut saves = client.take_save_request_recv().await.unwrap();
    for accepted in [true, false] {
        request_save(&mut saves, &mut host).await;
        let data: Vec<u8> = (0..p::MAX_PAYLOAD_SIZE + 17)
            .map(|i| (i % 251) as u8)
            .collect();
        let peer = async {
            host.expect(
                &[
                    p::SaveGuestVtl2StateRequest::new(p::GuestVtl2SaveRestoreStatus::MORE_DATA)
                        .as_bytes(),
                    &data[..p::MAX_PAYLOAD_SIZE],
                ]
                .concat(),
            )
            .await;
            host.expect(
                &[
                    p::SaveGuestVtl2StateRequest::new(p::GuestVtl2SaveRestoreStatus::SUCCESS)
                        .as_bytes(),
                    &data[p::MAX_PAYLOAD_SIZE..],
                ]
                .concat(),
            )
            .await;
            host.send(
                p::SaveGuestVtl2StateResponse::new(if accepted {
                    p::GuestVtl2SaveRestoreStatus::SUCCESS
                } else {
                    p::GuestVtl2SaveRestoreStatus::FAILURE
                })
                .as_bytes(),
            )
            .await;
        };
        let (result, ()) = (client.send_servicing_state(data.clone()), peer)
            .join()
            .await;
        assert_eq!(result.is_ok(), accepted);
    }
}

// Test: Report a local save failure when the host does not send an acknowledgement.
// Expected: The failure packet is delivered and the caller completes without
//       waiting for a response that the protocol does not provide.
#[async_test]
async fn servicing_failure_is_sent_without_waiting_for_host_response(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let mut saves = client.take_save_request_recv().await.unwrap();
    request_save(&mut saves, &mut host).await;
    client.send_servicing_failure("cannot save").await.unwrap();
    host.expect(
        p::SaveGuestVtl2StateRequest::new(p::GuestVtl2SaveRestoreStatus::FAILURE).as_bytes(),
    )
    .await;
}

// Test: Restore state received as multiple packets, then receive a failed restore.
// Expected: Successful data is concatenated without losing fragment boundaries;
//       failure discards partial bytes and a subsequent restore starts fresh.
#[async_test]
async fn servicing_restore_reassembles_data_and_rejects_host_failure(driver: DefaultDriver) {
    let (client, mut host, _task) = setup(&driver).await;
    let peer = async {
        host.expect(
            p::RestoreGuestVtl2StateRequest::new(p::GuestVtl2SaveRestoreStatus::REQUEST_DATA)
                .as_bytes(),
        )
        .await;
        for (bytes, status) in [
            (
                b"saved".as_slice(),
                p::GuestVtl2SaveRestoreStatus::MORE_DATA,
            ),
            (b"-state".as_slice(), p::GuestVtl2SaveRestoreStatus::SUCCESS),
        ] {
            host.send(
                &[
                    p::RestoreGuestVtl2StateResponse::new(bytes.len() as u32, status).as_bytes(),
                    bytes,
                ]
                .concat(),
            )
            .await;
        }
    };
    let (result, ()) = (client.get_saved_state_from_host(), peer).join().await;
    assert_eq!(result.unwrap(), b"saved-state");
    let peer = async {
        host.expect(
            p::RestoreGuestVtl2StateRequest::new(p::GuestVtl2SaveRestoreStatus::REQUEST_DATA)
                .as_bytes(),
        )
        .await;
        host.send(
            &[
                p::RestoreGuestVtl2StateResponse::new(7, p::GuestVtl2SaveRestoreStatus::MORE_DATA)
                    .as_bytes(),
                b"partial",
            ]
            .concat(),
        )
        .await;
        host.send(
            p::RestoreGuestVtl2StateResponse::new(0, p::GuestVtl2SaveRestoreStatus::FAILURE)
                .as_bytes(),
        )
        .await;
    };
    let (result, ()) = (client.get_saved_state_from_host(), peer).join().await;
    assert!(result.is_err());
    let result = host
        .exchange(
            client.get_saved_state_from_host(),
            p::RestoreGuestVtl2StateRequest::new(p::GuestVtl2SaveRestoreStatus::REQUEST_DATA)
                .as_bytes(),
            &[
                p::RestoreGuestVtl2StateResponse::new(5, p::GuestVtl2SaveRestoreStatus::SUCCESS)
                    .as_bytes(),
                b"fresh",
            ]
            .concat(),
        )
        .await
        .unwrap();
    assert_eq!(result, b"fresh");
}

// Test: Service a real GED save request and restore the resulting bytes in a new GET.
// Expected: The full multi-packet state survives the host round trip and fresh
//       transport, which reports restore success without reusing prior worker state.
#[async_test]
async fn host_requested_save_round_trips_state_to_a_fresh_transport(driver: DefaultDriver) {
    let mut get = super::new_transport_pair(
        driver.clone(),
        None,
        p::ProtocolVersion::NICKEL_REV2,
        None,
        None,
    )
    .await;
    let mut saves = get.client.take_save_request_recv().await.unwrap();
    let data: Vec<u8> = (0..p::MAX_PAYLOAD_SIZE + 517)
        .map(|i| (i % 241) as u8)
        .collect();
    let client = &get.client;
    let guest = async {
        let save = saves.recv().await.unwrap();
        assert_eq!(save.correlation_id, guid::Guid::ZERO);
        assert_eq!(save.timeout_hint, std::time::Duration::from_secs(60));
        assert!(!save.capabilities_flags.enable_nvme_keepalive());
        assert!(!save.capabilities_flags.enable_mana_keepalive());
        client.send_servicing_state(data.clone()).await.unwrap();
    };
    (get.test_ged_client.test_save_guest_vtl2_state(), guest)
        .join()
        .await;
    let saved = get.client.get_saved_state_from_host().await.unwrap();
    assert_eq!(saved, data);
    drop(get);

    let (client, mut host, _task) = setup(&driver).await;
    let peer = async {
        host.expect(&[1, 2, 21, 0, 3, 0]).await;
        let chunks: Vec<_> = saved.chunks(p::MAX_PAYLOAD_SIZE).collect();
        for (index, bytes) in chunks.iter().enumerate() {
            let status = if index + 1 == chunks.len() {
                p::GuestVtl2SaveRestoreStatus::SUCCESS
            } else {
                p::GuestVtl2SaveRestoreStatus::MORE_DATA
            };
            host.send(
                &[
                    p::RestoreGuestVtl2StateResponse::new(bytes.len() as u32, status).as_bytes(),
                    bytes,
                ]
                .concat(),
            )
            .await;
        }
    };
    let (restored, ()) = (client.get_saved_state_from_host(), peer).join().await;
    assert_eq!(restored.unwrap(), data);
    client.report_restore_result_to_host(true).await;
    host.expect(
        p::RestoreGuestVtl2StateHostNotification::new(p::GuestVtl2SaveRestoreStatus::SUCCESS)
            .as_bytes(),
    )
    .await;
}

// Test: Notify the host of restore success/failure, completed startup, and power changes.
// Expected: Each operation sends its own exact wire status, and startup
//       completion succeeds without requiring a host response.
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

// Test: Send fatal logging, a VTL crash, and a triple fault with register data.
// Expected: The flush completes only after the fatal log is sent, and crash
//       notifications preserve VP identity and complete register payloads.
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
    let expected = [
        p::TripleFaultNotification::new(9, p::TripleFaultType::UNRECOVERABLE_EXCEPTION, 2)
            .as_bytes(),
        registers.as_bytes(),
    ]
    .concat();
    client.triple_fault(9, p::TripleFaultType::UNRECOVERABLE_EXCEPTION, registers);
    host.expect(&expected).await;
}
