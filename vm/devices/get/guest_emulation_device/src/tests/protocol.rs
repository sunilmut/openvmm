// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Core GED wire requests, platform settings, VMGS, notifications, and errors.

use super::*;

struct FramebufferObserver(mesh::Sender<Option<u64>>);

#[async_trait::async_trait]
impl video_core::FramebufferControl for FramebufferObserver {
    async fn map(&mut self, gpa: u64) {
        self.0.send(Some(gpa));
    }

    async fn unmap(&mut self) {
        self.0.send(None);
    }

    async fn set_format(&mut self, _: video_core::FramebufferFormat) {
        panic!("GED must not change framebuffer format");
    }
}

async fn assert_uefi_platform_settings(
    driver: &DefaultDriver,
    template: wire::SecureBootTemplateType,
    expected_template: &str,
) {
    let mut cfg = config();
    cfg.secure_boot_template = template;
    cfg.smbios.system.manufacturer = Some("maker".into());
    cfg.smbios.system.serial_number = Some("serial".into());
    cfg.smbios.system.product_name = Some("product".into());
    cfg.smbios.system.version = Some("version".into());
    cfg.smbios.system.sku_number = Some("sku".into());
    cfg.smbios.system.family = Some("family".into());
    cfg.smbios.system.uuid = guid::guid!("00112233-4455-6677-8899-aabbccddeeff");
    let mut h = Harness::new(driver, cfg, None);
    h.connect().await;
    h.pipe
        .send(wire::DevicePlatformSettingsRequestV2::new().as_bytes())
        .await
        .unwrap();
    let bytes = h.receive().await;
    let (header, json) =
        wire::DevicePlatformSettingsResponseV2Rev1::read_from_prefix(&bytes).unwrap();
    assert_eq!(
        header.message_header.message_id(),
        wire::HostRequests::DEVICE_PLATFORM_SETTINGS_V2_REV1
    );
    assert_eq!(header.size as usize, json.len());
    assert_eq!(header.payload_state, wire::LargePayloadState::END);
    let s: wire::dps_json::DevicePlatformSettingsV2Json = serde_json::from_slice(json).unwrap();
    assert!(s.v1.com1.enable_port && !s.v1.com2.enable_port);
    assert_eq!(s.v1.serial_number, "serial");
    assert_eq!(s.v2.r#static.smbios.system_manufacturer, "maker");
    assert_eq!(s.v2.r#static.smbios.system_product_name, "product");
    assert_eq!(s.v2.r#static.smbios.system_version, "version");
    assert_eq!(s.v2.r#static.smbios.system_sku_number, "sku");
    assert_eq!(s.v2.r#static.smbios.system_family, "family");
    assert_eq!(
        s.v1.bios_guid,
        guid::guid!("00112233-4455-6677-8899-aabbccddeeff")
    );
    assert_eq!(
        serde_json::to_value(s.v1.secure_boot_template_id).unwrap(),
        expected_template
    );
    assert!(s.v2.r#static.vpci_boot_enabled && s.v2.r#static.force_dma_bounce_enabled);
    assert_eq!(s.v2.r#static.vtl2_settings, Some(vec![1, 2, 3]));
}

async fn assert_vmgs_ops(driver: &DefaultDriver, present: bool) {
    let disk = present.then(|| disklayer_ram::ram_disk(8192, false).unwrap());
    let mut h = Harness::new(driver, config(), disk);
    h.connect().await;
    let expected_status = if present {
        wire::VmgsIoStatus::SUCCESS
    } else {
        wire::VmgsIoStatus::DEVICE_ERROR
    };
    let info: wire::VmgsGetDeviceInfoResponse = h
        .request(wire::VmgsGetDeviceInfoRequest::new().as_bytes())
        .await;
    assert_eq!(
        info.message_header.message_id(),
        wire::HostRequests::VMGS_GET_DEVICE_INFO
    );
    assert_eq!(info.status, expected_status);
    let mut write = wire::VmgsWriteRequest::new(wire::VmgsWriteFlags::NONE, 1, 1)
        .as_bytes()
        .to_vec();
    write.extend_from_slice(&[0x5a; 512]);
    let w_resp: wire::VmgsWriteResponse = h.request(&write).await;
    assert_eq!(w_resp.status, expected_status);
    h.pipe
        .send(wire::VmgsReadRequest::new(wire::VmgsReadFlags::NONE, 1, 1).as_bytes())
        .await
        .unwrap();
    let bytes = h.receive().await;
    let (r_resp, data) = wire::VmgsReadResponse::read_from_prefix(&bytes).unwrap();
    assert_eq!(r_resp.status, expected_status);
    assert_eq!(data, if present { &[0x5a; 512][..] } else { &[] });
    let flush: wire::VmgsFlushResponse = h.request(wire::VmgsFlushRequest::new().as_bytes()).await;
    assert_eq!(flush.status, expected_status);
    if present {
        let bad_r: wire::VmgsReadResponse = h
            .request(wire::VmgsReadRequest::new(wire::VmgsReadFlags::NONE, 100, 1).as_bytes())
            .await;
        assert_eq!(bad_r.status, wire::VmgsIoStatus::DEVICE_ERROR);
        write[..size_of::<wire::VmgsWriteRequest>()].copy_from_slice(
            wire::VmgsWriteRequest::new(wire::VmgsWriteFlags::NONE, 100, 1).as_bytes(),
        );
        let bad_w: wire::VmgsWriteResponse = h.request(&write).await;
        assert_eq!(bad_w.status, wire::VmgsIoStatus::DEVICE_ERROR);
        h.pipe
            .send(wire::VmgsReadRequest::new(wire::VmgsReadFlags::NONE, 0, 3).as_bytes())
            .await
            .unwrap();
        let bytes = h.receive().await;
        let (ok_r, data) = wire::VmgsReadResponse::read_from_prefix(&bytes).unwrap();
        assert_eq!(
            ok_r.message_header.message_id(),
            wire::HostRequests::VMGS_READ
        );
        assert_eq!(ok_r.status, wire::VmgsIoStatus::SUCCESS);
        let mut expected = vec![0; 1536];
        expected[512..1024].fill(0x5a);
        assert_eq!(data, expected);
    }
}

fn malformed_packets() -> Vec<Vec<u8>> {
    let mut bad_version = wire::TimeRequest::new().as_bytes().to_vec();
    bad_version[0] = 0xff;
    let mut invalid_power = wire::PowerOffNotification::new(false);
    invalid_power.hibernate.0 = 2;
    let mut start = wire::StartVtl0CompleteNotification::new(wire::StartVtl0Status::SUCCESS, 8)
        .as_bytes()
        .to_vec();
    start.push(1);
    vec![
        vec![1],
        bad_version,
        wire::VersionResponse::new(true).as_bytes().to_vec(),
        wire::HeaderHostRequest::new(wire::HostRequests(0xeeee))
            .as_bytes()
            .to_vec(),
        wire::HeaderHostNotification::new(wire::HostNotifications(0xffff))
            .as_bytes()
            .to_vec(),
        invalid_power.as_bytes().to_vec(),
        start,
        wire::TripleFaultNotification::new(0, wire::TripleFaultType::UNRECOVERABLE_EXCEPTION, 1)
            .as_bytes()
            .to_vec(),
        wire::RestoreGuestVtl2StateHostNotification::new(
            wire::GuestVtl2SaveRestoreStatus::MORE_DATA,
        )
        .as_bytes()
        .to_vec(),
        wire::SaveGuestVtl2StateRequest::new(wire::GuestVtl2SaveRestoreStatus::SUCCESS)
            .as_bytes()
            .to_vec(),
        wire::ModifyVtl2SettingsCompleteNotification::new(
            wire::ModifyVtl2SettingsStatus::SUCCESS,
            0,
        )
        .as_bytes()
        .to_vec(),
    ]
}

const FIRMWARE_EVENT_MAP: [(wire::EventLogId, FirmwareEvent); 6] = [
    (wire::EventLogId::BOOT_ATTEMPT, FirmwareEvent::BootAttempt),
    (wire::EventLogId::BOOT_SUCCESS, FirmwareEvent::BootSuccess),
    (
        wire::EventLogId::BOOT_SUCCESS_SECURE_BOOT_FAILED,
        FirmwareEvent::BootSuccess,
    ),
    (wire::EventLogId::BOOT_FAILURE, FirmwareEvent::BootFailed),
    (
        wire::EventLogId::BOOT_FAILURE_SECURE_BOOT_FAILED,
        FirmwareEvent::BootFailed,
    ),
    (
        wire::EventLogId::NO_BOOT_DEVICE,
        FirmwareEvent::NoBootDevice,
    ),
];

const IGNORED_EVENT_IDS: [wire::EventLogId; 9] = [
    wire::EventLogId::ATTESTATION_FAILED,
    wire::EventLogId::VMGS_FILE_CLEAR,
    wire::EventLogId::VMGS_INIT_FAILED,
    wire::EventLogId::VMGS_INVALID_FORMAT,
    wire::EventLogId::VMGS_CORRUPT_FORMAT,
    wire::EventLogId::KEY_NOT_RELEASED,
    wire::EventLogId::DEK_DECRYPTION_FAILED,
    wire::EventLogId::WATCHDOG_TIMEOUT_RESET,
    wire::EventLogId(0xffff),
];

// Test: Request host UTC time on a negotiated GED channel.
// Expected: Returned Windows FILETIME falls within the enclosing host window.
#[async_test]
async fn time_request_returns_current_windows_filetime(driver: DefaultDriver) {
    let mut h = Harness::new(&driver, config(), None);
    h.connect().await;
    let before = std::time::SystemTime::now();
    let time: wire::TimeResponse = h.request(wire::TimeRequest::new().as_bytes()).await;
    let windows_epoch = 116444736000000000_i64;
    let lower = before
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        / 100;
    let upper = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        / 100;
    assert!((lower..=upper).contains(&((time.utc - windows_epoch) as u128)));
}

// Test: Send BIOS finalize, RAM-range, and load-firmware requests.
// Expected: Responses carry protocol IDs and expected status codes.
#[async_test]
async fn basic_requests_use_real_pipe_responses(driver: DefaultDriver) {
    let mut h = Harness::new(&driver, config(), None);
    h.connect().await;
    let bios = wire::BiosBootFinalizeRequest {
        message_header: wire::HeaderGeneric::new(wire::HostRequests::BIOS_BOOT_FINALIZE),
        value: 1,
        _pad: 0,
    };
    let r: wire::BiosBootFinalizeResponse = h.request(bios.as_bytes()).await;
    assert_eq!(
        r.message_header.message_id(),
        wire::HostRequests::BIOS_BOOT_FINALIZE
    );
    let create = wire::CreateRamGpaRangeRequest::new(1, 0x1000, 2, 0, Default::default());
    let r: wire::CreateRamGpaRangeResponse = h.request(create.as_bytes()).await;
    assert_eq!(r.status, wire::CreateRamGpaRangeStatus::FAILED);
    let reset = wire::ResetRamGpaRangeRequest::new(1);
    let r: wire::ResetRamGpaRangeResponse = h.request(reset.as_bytes()).await;
    assert_eq!(
        r.message_header.message_id(),
        wire::HostRequests::RESET_RAM_GPA_RANGE
    );
    let load = wire::LoadFirmwareRequest::new(42);
    let r: wire::LoadFirmwareResponse = h.request(load.as_bytes()).await;
    assert_eq!(
        (r.status, { r.entry_point_image_offset }),
        (wire::LoadFirmwareStatus::SUCCESS, 0)
    );
}

// Test: Request framebuffer map and unmap when no framebuffer backend exists.
// Expected: Both requests return FAILURE without closing the channel.
#[async_test]
async fn framebuffer_requests_without_backend_return_failure(driver: DefaultDriver) {
    let mut h = Harness::new(&driver, config(), None);
    h.connect().await;
    let map = wire::MapFramebufferRequest::new(0x1000);
    let r: wire::MapFramebufferResponse = h.request(map.as_bytes()).await;
    assert_eq!({ r.status }, wire::MapFramebufferStatus::FAILURE);
    let unmap = wire::UnmapFramebufferRequest::new();
    let r: wire::UnmapFramebufferResponse = h.request(unmap.as_bytes()).await;
    assert_eq!({ r.status }, wire::UnmapFramebufferStatus::FAILURE);
    h.barrier().await;
}

// Test: Request platform settings for UEFI secure-boot templates.
// Expected: Wire JSON preserves SMBIOS overrides and template names.
#[async_test]
async fn platform_settings_forward_uefi_configuration(driver: DefaultDriver) {
    let templates = [
        (wire::SecureBootTemplateType::SECURE_BOOT_DISABLED, "None"),
        (
            wire::SecureBootTemplateType::MICROSOFT_WINDOWS,
            "MicrosoftWindows",
        ),
        (
            wire::SecureBootTemplateType::MICROSOFT_UEFI_CERTIFICATE_AUTHORITY,
            "MicrosoftUEFICertificateAuthority",
        ),
    ];
    for (template, expected) in templates {
        assert_uefi_platform_settings(&driver, template, expected).await;
    }
}

// Test: Request platform settings for PCAT firmware with custom boot order.
// Expected: Wire JSON reports PCAT mode, boot order, and disabled VPCI boot.
#[async_test]
async fn platform_settings_forward_pcat_boot_order(driver: DefaultDriver) {
    let mut cfg = config();
    let order = [
        wire::dps_json::PcatBootDevice::Network,
        wire::dps_json::PcatBootDevice::Optical,
        wire::dps_json::PcatBootDevice::HardDrive,
        wire::dps_json::PcatBootDevice::Floppy,
    ];
    cfg.firmware = GuestFirmwareConfig::Pcat { boot_order: order };
    let mut h = Harness::new(&driver, cfg, None);
    h.connect().await;
    let req = wire::DevicePlatformSettingsRequestV2::new();
    h.pipe.send(req.as_bytes()).await.unwrap();
    let bytes = h.receive().await;
    let (_, json) = wire::DevicePlatformSettingsResponseV2Rev1::read_from_prefix(&bytes).unwrap();
    let s: wire::dps_json::DevicePlatformSettingsV2Json = serde_json::from_slice(json).unwrap();
    assert!(s.v2.r#static.firmware_mode_is_pcat && !s.v2.r#static.vpci_boot_enabled);
    assert_eq!(
        serde_json::to_value(s.v2.r#static.pcat_boot_device_order).unwrap(),
        serde_json::to_value(Some(order)).unwrap()
    );
}

// Test: Read, write, and flush VMGS with absent disk and out-of-range sectors.
// Expected: Valid I/O round-trips; bad offsets return DEVICE_ERROR safely.
#[async_test]
async fn vmgs_roundtrip_and_device_errors(driver: DefaultDriver) {
    for present in [false, true] {
        assert_vmgs_ops(&driver, present).await;
    }
}

// Test: Forward power, reset, triple-fault, and IPMI SEL notifications.
// Expected: Each supported notification reaches its observer with exact data.
#[async_test]
async fn power_and_ipmi_notifications_reach_external_observers(driver: DefaultDriver) {
    let mut h = Harness::new(&driver, config(), None);
    h.connect().await;
    for (hibernate, exp) in [
        (false, PowerRequest::PowerOff),
        (true, PowerRequest::Hibernate),
    ] {
        let msg = wire::PowerOffNotification::new(hibernate);
        h.pipe.send(msg.as_bytes()).await.unwrap();
        assert_eq!(h.power.next().await.unwrap(), exp);
    }
    let rst = wire::ResetNotification::new();
    h.pipe.send(rst.as_bytes()).await.unwrap();
    assert_eq!(h.power.next().await.unwrap(), PowerRequest::Reset);
    let sel = wire::IpmiSelNotification::new(19, [0x5a; wire::IPMI_SEL_RECORD_SIZE]);
    h.pipe.send(sel.as_bytes()).await.unwrap();
    let event = h.ipmi.next().await.unwrap();
    assert_eq!(event.record_id, 19);
    assert_eq!(event.record.as_bytes(), &[0x5a; wire::IPMI_SEL_RECORD_SIZE]);
    let fault =
        wire::TripleFaultNotification::new(3, wire::TripleFaultType::UNRECOVERABLE_EXCEPTION, 0);
    h.pipe.send(fault.as_bytes()).await.unwrap();
    assert_eq!(
        h.power.next().await.unwrap(),
        PowerRequest::TripleFault { vp: 3 }
    );
}

// Test: Forward boot firmware events and send non-forwarded/unknown event IDs.
// Expected: Boot events arrive once; informational/unknown IDs stay silent.
#[async_test]
async fn firmware_event_notifications_filter_informational_ids(driver: DefaultDriver) {
    let mut h = Harness::new(&driver, config(), None);
    h.connect().await;
    for (event, expected) in FIRMWARE_EVENT_MAP {
        h.pipe
            .send(wire::EventLogNotification::new(event).as_bytes())
            .await
            .unwrap();
        assert_eq!(h.events.next().await.unwrap(), expected);
    }
    for event in IGNORED_EVENT_IDS {
        h.pipe
            .send(wire::EventLogNotification::new(event).as_bytes())
            .await
            .unwrap();
    }
    h.barrier().await;
    assert!(futures::poll!(h.events.next()).is_pending());
}

// Test: Query guest-state protection using both protocol variants.
// Expected: Stub reports no registry seed and returns zeroed response bytes.
#[async_test]
async fn guest_state_protection_stub_responses_are_well_formed(driver: DefaultDriver) {
    let mut h = Harness::new(&driver, config(), None);
    h.connect().await;
    let r: wire::GuestStateProtectionByIdResponse = h
        .request(wire::GuestStateProtectionByIdRequest::new().as_bytes())
        .await;
    assert!(r.extended_status_flags.no_registry_file());
    assert_eq!(r.seed.length, 0);
    let mut req = wire::GuestStateProtectionRequest::new_zeroed();
    req.message_header = wire::HeaderGeneric::new(wire::HostRequests::GUEST_STATE_PROTECTION);
    let r: wire::GuestStateProtectionResponse = h.request(req.as_bytes()).await;
    assert_eq!(
        r.message_header.message_id(),
        wire::HostRequests::GUEST_STATE_PROTECTION
    );
    assert_eq!(
        &r.as_bytes()[4..],
        &[0; size_of::<wire::GuestStateProtectionResponse>() - 4]
    );
}

// Test: Send invalid headers, unknown requests, and bad notification lengths.
// Expected: Worker exits with an error without acknowledging invalid input.
#[async_test]
async fn malformed_inputs_fail_without_acknowledgement(driver: DefaultDriver) {
    for bytes in malformed_packets() {
        let mut h = Harness::new(&driver, config(), None);
        h.connect().await;
        h.pipe.send(&bytes).await.unwrap();
        assert!(
            h._task.await.is_err(),
            "malformed packet accepted: {bytes:?}"
        );
        assert!(futures::poll!(h.pipe.recv(&mut [0; 16])).is_pending());
    }
}

// Test: Map and unmap a framebuffer through the guest pipe interface.
// Expected: Registered backend receives GPA and unmap; replies report SUCCESS.
#[async_test]
async fn framebuffer_requests_reach_the_registered_backend(driver: DefaultDriver) {
    let (send, mut recv) = mesh::channel();
    let fb = Some(Box::new(FramebufferObserver(send)) as Box<dyn video_core::FramebufferControl>);
    let mut h = Harness::with_framebuffer(&driver, config(), None, fb);
    h.connect().await;
    let r: wire::MapFramebufferResponse = h
        .request(wire::MapFramebufferRequest::new(0x12345000).as_bytes())
        .await;
    assert_eq!({ r.status }, wire::MapFramebufferStatus::SUCCESS);
    assert_eq!(recv.next().await, Some(Some(0x12345000)));
    let r: wire::UnmapFramebufferResponse = h
        .request(wire::UnmapFramebufferRequest::new().as_bytes())
        .await;
    assert_eq!({ r.status }, wire::UnmapFramebufferStatus::SUCCESS);
    assert_eq!(recv.next().await, Some(None));
}

// Test: Submit attestation requests with oversized lengths and invalid report.
// Expected: Oversized lengths return InvalidIgvmAttestRequest; bad report errs.
#[async_test]
async fn attestation_rejects_invalid_lengths_and_reports(driver: DefaultDriver) {
    for field in 0..4 {
        let mut req = wire::IgvmAttestRequest::new_zeroed();
        req.message_header = wire::HeaderGeneric::new(wire::HostRequests::IGVM_ATTEST);
        match field {
            0 => req.agent_data_length = req.agent_data.len() as u32 + 1,
            1 => req.report_length = req.report.len() as u32 + 1,
            2 => req.number_gpa = req.shared_gpa.len() as u32 + 1,
            3 => req.number_gpa = 1,
            _ => unreachable!(),
        }
        let mut h = Harness::new(&driver, config(), None);
        h.connect().await;
        h.pipe.send(req.as_bytes()).await.unwrap();
        let err = h._task.await.unwrap_err();
        if field < 3 {
            assert!(matches!(err, super::super::Error::InvalidIgvmAttestRequest));
        } else {
            assert!(matches!(err, super::super::Error::TestIgvmAgent(_)));
        }
        assert!(futures::poll!(h.pipe.recv(&mut [0; 16])).is_pending());
    }
}
