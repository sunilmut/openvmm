// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! VTL2 settings, VTL0 start, save/restore, and scripted test_utilities tests.

use super::*;

async fn expect_modify_notification(h: &mut Harness, expected: &[u8]) {
    let bytes = h.receive().await;
    let (header, payload) =
        wire::ModifyVtl2SettingsRev1Notification::read_from_prefix(&bytes).unwrap();
    assert_eq!(
        header.message_header.message_id(),
        wire::GuestNotifications::MODIFY_VTL2_SETTINGS_REV1
    );
    assert_eq!(header.size as usize, expected.len());
    assert_eq!(header.payload_state, wire::LargePayloadState::END);
    assert_eq!(payload, expected);
}

async fn send_save_chunk(h: &mut Harness, status: wire::GuestVtl2SaveRestoreStatus, data: &[u8]) {
    let mut packet = wire::SaveGuestVtl2StateRequest::new(status)
        .as_bytes()
        .to_vec();
    packet.extend_from_slice(data);
    h.pipe.send(&packet).await.unwrap();
}

async fn expect_restore_chunk(
    h: &mut Harness,
    expected_status: wire::GuestVtl2SaveRestoreStatus,
    expected_data: &[u8],
) {
    let packet = h.receive().await;
    let (header, data) = wire::RestoreGuestVtl2StateResponse::read_from_prefix(&packet).unwrap();
    assert_eq!(
        header.message_header.message_id(),
        wire::HostRequests::RESTORE_GUEST_VTL2_STATE
    );
    assert_eq!({ header.restore_status }, expected_status);
    assert_eq!(header.data_length as usize, expected_data.len());
    assert_eq!(data, expected_data);
}

async fn assert_independent_completion_order(h: &mut Harness, nvme: bool) {
    let settings = if nvme {
        &b"first-settings"[..]
    } else {
        &b"second-settings"[..]
    };
    let state = if nvme {
        &b"first-state"[..]
    } else {
        &b"second-state"[..]
    };
    let mut modify = Box::pin(
        h.requests
            .call(GuestEmulationRequest::ModifyVtl2Settings, settings.to_vec()),
    );
    expect_modify_notification(h, settings).await;
    let mut save = Box::pin(h.requests.call(
        GuestEmulationRequest::SaveGuestVtl2State,
        GuestServicingFlags {
            nvme_keepalive: nvme,
            mana_keepalive: !nvme,
        },
    ));
    let notif: wire::SaveGuestVtl2StateNotification = h.response().await;
    assert_eq!(
        notif.message_header.message_id(),
        wire::GuestNotifications::SAVE_GUEST_VTL2_STATE
    );
    assert_eq!({ notif.correlation_id }, guid::Guid::ZERO);
    assert_eq!({ notif.timeout_hint_secs }, 60);
    let flags = notif.capabilities_flags;
    assert_eq!(
        flags.as_bytes(),
        if nvme {
            [1, 0, 0, 0, 0, 0, 0, 0]
        } else {
            [2, 0, 0, 0, 0, 0, 0, 0]
        }
    );
    assert!(futures::poll!(&mut modify).is_pending());
    assert!(futures::poll!(&mut save).is_pending());
    let ok_mod = wire::ModifyVtl2SettingsCompleteNotification::new(
        wire::ModifyVtl2SettingsStatus::SUCCESS,
        0,
    );
    if nvme {
        h.pipe.send(ok_mod.as_bytes()).await.unwrap();
        (&mut modify).await.unwrap().unwrap();
        assert!(futures::poll!(&mut save).is_pending());
    }
    send_save_chunk(h, wire::GuestVtl2SaveRestoreStatus::SUCCESS, state).await;
    let resp: wire::SaveGuestVtl2StateResponse = h.response().await;
    assert_eq!(
        resp.message_header.message_id(),
        wire::HostRequests::SAVE_GUEST_VTL2_STATE
    );
    assert_eq!(resp.save_status, wire::GuestVtl2SaveRestoreStatus::SUCCESS);
    save.await.unwrap().unwrap();
    if !nvme {
        assert!(futures::poll!(&mut modify).is_pending());
        h.pipe.send(ok_mod.as_bytes()).await.unwrap();
        modify.await.unwrap().unwrap();
    }
    let req =
        wire::RestoreGuestVtl2StateRequest::new(wire::GuestVtl2SaveRestoreStatus::REQUEST_DATA);
    h.pipe.send(req.as_bytes()).await.unwrap();
    expect_restore_chunk(h, wire::GuestVtl2SaveRestoreStatus::SUCCESS, state).await;
    h.barrier().await;
    assert!(futures::poll!(h.pipe.recv(&mut [0; wire::MAX_MESSAGE_SIZE])).is_pending());
}

async fn assert_vtl0_start_case(driver: &DefaultDriver, success: bool) {
    let mut h = Harness::new(driver, config(), None);
    h.connect().await;
    let waiting = h.requests.call(GuestEmulationRequest::WaitForVtl0Start, ());
    h.barrier().await;
    let detail = if success {
        &b""[..]
    } else {
        &b"boot failed"[..]
    };
    let status = if success {
        wire::StartVtl0Status::SUCCESS
    } else {
        wire::StartVtl0Status::FAILURE
    };
    let mut bytes = wire::StartVtl0CompleteNotification::new(status, detail.len() as u32)
        .as_bytes()
        .to_vec();
    bytes.extend_from_slice(detail);
    h.pipe.send(&bytes).await.unwrap();
    let result = waiting.await.unwrap();
    assert_eq!(result.is_ok(), success);
    if let Err(error) = &result {
        assert_eq!(error.0, "boot failed");
    }
    let later = h
        .requests
        .call(GuestEmulationRequest::WaitForVtl0Start, ())
        .await
        .unwrap();
    assert_eq!(later.is_ok(), success);
    if !success {
        assert_eq!(h.power.next().await.unwrap(), PowerRequest::PowerOff);
    }
}

async fn send_modify_complete(h: &mut Harness, status: wire::ModifyVtl2SettingsStatus, msg: &[u8]) {
    let mut resp = wire::ModifyVtl2SettingsCompleteNotification::new(status, msg.len() as u32)
        .as_bytes()
        .to_vec();
    resp.extend_from_slice(msg);
    h.pipe.send(&resp).await.unwrap();
}

async fn request_restore(h: &mut Harness) {
    let req =
        wire::RestoreGuestVtl2StateRequest::new(wire::GuestVtl2SaveRestoreStatus::REQUEST_DATA);
    h.pipe.send(req.as_bytes()).await.unwrap();
}

// Test: Issue settings modifications and reject overlapping requests.
// Expected: Concurrent calls return OperationInProgress; completion succeeds.
#[async_test]
async fn settings_modifications_complete_and_reject_overlap(driver: DefaultDriver) {
    let mut h = Harness::new(&driver, config(), None);
    h.connect().await;
    h.requests
        .call(GuestEmulationRequest::WaitForConnect, ())
        .await
        .unwrap();
    let first = h.requests.call(
        GuestEmulationRequest::ModifyVtl2Settings,
        b"settings".to_vec(),
    );
    expect_modify_notification(&mut h, b"settings").await;
    let dup = h
        .requests
        .call(GuestEmulationRequest::ModifyVtl2Settings, vec![])
        .await
        .unwrap();
    assert!(matches!(
        dup,
        Err(get_resources::ged::ModifyVtl2SettingsError::OperationInProgress)
    ));
    send_modify_complete(&mut h, wire::ModifyVtl2SettingsStatus::SUCCESS, b"").await;
    first.await.unwrap().unwrap();
}

// Test: Reject oversized settings and propagate guest-reported failure text.
// Expected: Oversized fails locally; guest FAILURE returns its error message.
#[async_test]
async fn settings_modifications_reject_oversize_and_surface_guest_error(driver: DefaultDriver) {
    let mut h = Harness::new(&driver, config(), None);
    h.connect().await;
    let big = vec![0; wire::MAX_PAYLOAD_SIZE + 1];
    let large = h
        .requests
        .call(GuestEmulationRequest::ModifyVtl2Settings, big)
        .await
        .unwrap();
    assert!(matches!(
        large,
        Err(get_resources::ged::ModifyVtl2SettingsError::LargeSettingsNotSupported)
    ));
    let failed = h.requests.call(
        GuestEmulationRequest::ModifyVtl2Settings,
        b"second".to_vec(),
    );
    expect_modify_notification(&mut h, b"second").await;
    send_modify_complete(&mut h, wire::ModifyVtl2SettingsStatus::FAILURE, b"denied").await;
    let res = failed.await.unwrap();
    assert!(
        matches!(res, Err(get_resources::ged::ModifyVtl2SettingsError::Guest(m)) if m == "denied")
    );
}

// Test: Wait for VTL0 start before and after guest success or failure report.
// Expected: All waiters observe the same result; failure triggers PowerOff.
#[async_test]
async fn vtl0_start_waiters_observe_success_and_failure(driver: DefaultDriver) {
    for success in [true, false] {
        assert_vtl0_start_case(&driver, success).await;
    }
}

async fn start_save_rpc(
    h: &mut Harness,
    flags: GuestServicingFlags,
) -> (
    impl Future<Output = Result<Result<(), get_resources::ged::SaveRestoreError>, mesh::rpc::RpcError>>
    + use<>,
    wire::SaveGuestVtl2StateNotification,
) {
    let save = h
        .requests
        .call(GuestEmulationRequest::SaveGuestVtl2State, flags);
    let notif: wire::SaveGuestVtl2StateNotification = h.response().await;
    (save, notif)
}

async fn finish_save_ok(
    h: &mut Harness,
    save: impl Future<
        Output = Result<Result<(), get_resources::ged::SaveRestoreError>, mesh::rpc::RpcError>,
    >,
) {
    let resp: wire::SaveGuestVtl2StateResponse = h.response().await;
    assert_eq!(resp.save_status, wire::GuestVtl2SaveRestoreStatus::SUCCESS);
    save.await.unwrap().unwrap();
}

async fn send_restore_status(h: &mut Harness, st: wire::GuestVtl2SaveRestoreStatus) {
    let msg = wire::RestoreGuestVtl2StateHostNotification::new(st);
    h.pipe.send(msg.as_bytes()).await.unwrap();
}

async fn assert_overlapping_save_rejected(h: &Harness) {
    let err = h
        .requests
        .call(
            GuestEmulationRequest::SaveGuestVtl2State,
            Default::default(),
        )
        .await
        .unwrap();
    assert!(matches!(
        err,
        Err(get_resources::ged::SaveRestoreError::OperationInProgress)
    ));
}

// Test: Save multi-chunk VTL2 state, reject overlap, and restore in chunks.
// Expected: Capability flags survive and restore emits MORE_DATA then SUCCESS.
#[async_test]
async fn save_restore_streams_bytes_and_rejects_overlapping_saves(driver: DefaultDriver) {
    use wire::GuestVtl2SaveRestoreStatus as Status;
    let mut h = Harness::new(&driver, config(), None);
    h.connect().await;
    let flags = GuestServicingFlags {
        nvme_keepalive: true,
        mana_keepalive: true,
    };
    let (save, notif) = start_save_rpc(&mut h, flags).await;
    let cap_flags = notif.capabilities_flags;
    assert!(cap_flags.enable_nvme_keepalive() && cap_flags.enable_mana_keepalive());
    assert_overlapping_save_rejected(&h).await;
    let bytes: Vec<u8> = (0..wire::MAX_PAYLOAD_SIZE + 23).map(|i| i as u8).collect();
    let (head, tail) = bytes.split_at(wire::MAX_PAYLOAD_SIZE);
    send_save_chunk(&mut h, Status::MORE_DATA, head).await;
    send_save_chunk(&mut h, Status::SUCCESS, tail).await;
    finish_save_ok(&mut h, save).await;
    request_restore(&mut h).await;
    expect_restore_chunk(&mut h, Status::MORE_DATA, head).await;
    expect_restore_chunk(&mut h, Status::SUCCESS, tail).await;
    send_restore_status(&mut h, Status::SUCCESS).await;
    send_restore_status(&mut h, Status::FAILURE).await;
    h.barrier().await;
}

// Test: Fail a chunked save after a partial payload, then retry and restore.
// Expected: Retry succeeds and restores only fresh bytes without old prefix.
#[async_test]
async fn failed_chunked_save_does_not_contaminate_the_next_save(driver: DefaultDriver) {
    use wire::GuestVtl2SaveRestoreStatus as Status;
    let mut h = Harness::new(&driver, config(), None);
    h.connect().await;
    let (failed, _) = start_save_rpc(&mut h, Default::default()).await;
    send_save_chunk(&mut h, Status::MORE_DATA, b"discarded").await;
    send_save_chunk(&mut h, Status::FAILURE, b"").await;
    let err = failed.await.unwrap();
    assert!(matches!(
        err,
        Err(get_resources::ged::SaveRestoreError::GuestError)
    ));
    let (retry, _) = start_save_rpc(&mut h, Default::default()).await;
    send_save_chunk(&mut h, Status::SUCCESS, b"fresh-state").await;
    finish_save_ok(&mut h, retry).await;
    request_restore(&mut h).await;
    expect_restore_chunk(&mut h, Status::SUCCESS, b"fresh-state").await;
    h.barrier().await;
}

// Test: Run settings modification and state save together in both orders.
// Expected: Each completion resolves only its RPC and preserves flags/payload.
#[async_test]
async fn settings_and_save_completions_remain_independent(driver: DefaultDriver) {
    let mut h = Harness::new(&driver, config(), None);
    h.connect().await;
    for nvme in [true, false] {
        assert_independent_completion_order(&mut h, nvme).await;
    }
}

async fn assert_peer_stays_healthy(peer: &mut Harness) {
    let r: wire::LoadFirmwareResponse = peer
        .request(wire::LoadFirmwareRequest::new(7).as_bytes())
        .await;
    assert_eq!(
        (r.status, { r.entry_point_image_offset }),
        (wire::LoadFirmwareStatus::SUCCESS, 0)
    );
    peer.pipe
        .send(wire::ResetNotification::new().as_bytes())
        .await
        .unwrap();
    assert_eq!(peer.power.next().await, Some(PowerRequest::Reset));
    peer.barrier().await;
    assert!(futures::poll!(peer.power.next()).is_pending());
}

// Test: Send an invalid settings completion while settings/save are pending.
// Expected: Only that channel errors and drops RPCs; peer device keeps running.
#[async_test]
async fn invalid_completion_closes_only_its_device_requests(driver: DefaultDriver) {
    let mut h = Harness::new(&driver, config(), None);
    let mut peer = Harness::new(&driver, config(), None);
    h.connect().await;
    peer.connect().await;
    let mut modify = Box::pin(h.requests.call(
        GuestEmulationRequest::ModifyVtl2Settings,
        b"pending-settings".to_vec(),
    ));
    expect_modify_notification(&mut h, b"pending-settings").await;
    let mut save = Box::pin(h.requests.call(
        GuestEmulationRequest::SaveGuestVtl2State,
        Default::default(),
    ));
    let _: wire::SaveGuestVtl2StateNotification = h.response().await;
    assert!(futures::poll!(&mut modify).is_pending() && futures::poll!(&mut save).is_pending());
    send_modify_complete(&mut h, wire::ModifyVtl2SettingsStatus(0xffff), b"").await;
    assert!(matches!(
        h._task.await,
        Err(super::super::Error::InvalidFieldValue)
    ));
    assert!(modify.await.is_err() && save.await.is_err());
    assert!(futures::poll!(h.pipe.recv(&mut [0; wire::MAX_MESSAGE_SIZE])).is_pending());
    assert_peer_stays_healthy(&mut peer).await;
}

#[cfg(feature = "test_utilities")]
mod scripted {
    use super::*;
    use crate::test_utilities::Event;
    use crate::test_utilities::TestGetResponses;
    use crate::test_utilities::create_host_channel;

    fn scripted_responses() -> Vec<TestGetResponses> {
        vec![
            TestGetResponses::new(Event::Response(
                wire::TimeResponse::new(1, 2, 3, false).as_bytes().to_vec(),
            ))
            .add_response(Event::Response(
                wire::BatteryStatusNotification::new(
                    wire::BatteryStatusFlags::new().with_battery_present(true),
                    100,
                    50,
                    1,
                )
                .as_bytes()
                .to_vec(),
            )),
            TestGetResponses::default(),
            TestGetResponses::default(),
            TestGetResponses::new(Event::Halt(PowerRequest::PowerOff)),
            TestGetResponses::new(Event::Halt(PowerRequest::Reset)),
            TestGetResponses::new(Event::Response(
                wire::VmgsWriteResponse::new(wire::VmgsIoStatus::SUCCESS)
                    .as_bytes()
                    .to_vec(),
            )),
            TestGetResponses::new(Event::Response(
                wire::VmgsReadResponse::new(wire::VmgsIoStatus::SUCCESS)
                    .as_bytes()
                    .to_vec(),
            )),
        ]
    }

    async fn recv_msg(guest: &mut MessagePipe<FlatRingMem>) -> Vec<u8> {
        let mut buf = vec![0; wire::MAX_MESSAGE_SIZE];
        let n = guest.recv(&mut buf).await.unwrap();
        buf.truncate(n);
        buf
    }

    async fn assert_scripted_vmgs_roundtrip(guest: &mut MessagePipe<FlatRingMem>) {
        let mut wr = wire::VmgsWriteRequest::new(wire::VmgsWriteFlags::NONE, 1, 1)
            .as_bytes()
            .to_vec();
        wr.extend_from_slice(&[0x76; 512]);
        guest.send(&wr).await.unwrap();
        let wr_r = wire::VmgsWriteResponse::read_from_bytes(&recv_msg(guest).await).unwrap();
        assert_eq!(wr_r.status, wire::VmgsIoStatus::SUCCESS);
        let rd = wire::VmgsReadRequest::new(wire::VmgsReadFlags::NONE, 1, 1);
        guest.send(rd.as_bytes()).await.unwrap();
        let raw = recv_msg(guest).await;
        let (hdr, bytes) = wire::VmgsReadResponse::read_from_prefix(&raw).unwrap();
        assert_eq!(
            (hdr.status, bytes),
            (wire::VmgsIoStatus::SUCCESS, &[0x76; 512][..])
        );
    }

    async fn negotiate_rs5(guest: &mut MessagePipe<FlatRingMem>, retry_invalid: bool) {
        if retry_invalid {
            let bad = wire::VersionRequest::new(wire::ProtocolVersion::INVALID);
            guest.send(bad.as_bytes()).await.unwrap();
            let r = wire::VersionResponse::read_from_bytes(&recv_msg(guest).await).unwrap();
            assert_eq!(r.version_accepted.0, 0);
        }
        let ok = wire::VersionRequest::new(wire::ProtocolVersion::RS5);
        guest.send(ok.as_bytes()).await.unwrap();
        let r = wire::VersionResponse::read_from_bytes(&recv_msg(guest).await).unwrap();
        assert_eq!(r.version_accepted.0, 1);
    }

    async fn recv_typed<T: FromBytes>(guest: &mut MessagePipe<FlatRingMem>) -> T {
        T::read_from_bytes(&recv_msg(guest).await).unwrap()
    }

    // Test: Run scripted GED peer with version retries, halts, and VMGS I/O.
    // Expected: Replies preserve boundaries and VMGS reads return written data.
    #[async_test]
    async fn scripted_peer_supports_notifications_and_vmgs_data(driver: DefaultDriver) {
        let (host, mut guest) = connected_message_pipes(65536);
        let resps = Some(scripted_responses());
        let _client =
            create_host_channel(driver, host, resps, wire::ProtocolVersion::RS5, None, None);
        negotiate_rs5(&mut guest, true).await;
        guest
            .send(wire::TimeRequest::new().as_bytes())
            .await
            .unwrap();
        let t: wire::TimeResponse = recv_typed(&mut guest).await;
        let b: wire::BatteryStatusNotification = recv_typed(&mut guest).await;
        assert_eq!((t.utc, b.remaining_capacity), (2, 50));
        let ev = wire::EventLogNotification::new(wire::EventLogId::BOOT_SUCCESS);
        let sel = wire::IpmiSelNotification::new(1, [0; wire::IPMI_SEL_RECORD_SIZE]);
        let off = wire::PowerOffNotification::new(false);
        let rst = wire::ResetNotification::new();
        for msg in [
            ev.as_bytes(),
            sel.as_bytes(),
            off.as_bytes(),
            rst.as_bytes(),
        ] {
            guest.send(msg).await.unwrap();
        }
        assert_scripted_vmgs_roundtrip(&mut guest).await;
    }

    fn build_save_state_msg(payload: &[u8]) -> Vec<u8> {
        let mut req =
            wire::SaveGuestVtl2StateRequest::new(wire::GuestVtl2SaveRestoreStatus::SUCCESS)
                .as_bytes()
                .to_vec();
        req.extend_from_slice(payload);
        req
    }

    // Test: Use automated GED helper and request a VTL2 save from its client.
    // Expected: Helper completes save only after guest sends SUCCESS state.
    #[async_test]
    async fn automated_helper_completes_client_save_request(driver: DefaultDriver) {
        let (host, mut guest) = connected_message_pipes(65536);
        let mem = Some(GuestMemory::allocate(65536));
        let mut client = create_host_channel(
            driver,
            host,
            None,
            wire::ProtocolVersion::RS5,
            mem,
            Some(Default::default()),
        );
        negotiate_rs5(&mut guest, false).await;
        let b: wire::BatteryStatusNotification = recv_typed(&mut guest).await;
        assert!(b.flags.battery_present());
        let mut save = Box::pin(client.test_save_guest_vtl2_state());
        assert!(futures::poll!(&mut save).is_pending());
        let n: wire::SaveGuestVtl2StateNotification = recv_typed(&mut guest).await;
        let id = n.message_header.message_id();
        assert_eq!(id, wire::GuestNotifications::SAVE_GUEST_VTL2_STATE);
        guest.send(&build_save_state_msg(b"state")).await.unwrap();
        let r: wire::SaveGuestVtl2StateResponse = recv_typed(&mut guest).await;
        assert_eq!(r.save_status, wire::GuestVtl2SaveRestoreStatus::SUCCESS);
        save.await;
    }
}
