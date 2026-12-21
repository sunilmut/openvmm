// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Save/restore, GSP, VPCI, VGA, RAM range, firmware, and DPS feature tests.

use super::*;

const GUID: Guid = guid::guid!("00112233-4455-6677-8899-aabbccddeeff");
const GUID_BYTES: [u8; 16] = [
    0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

// Test: Serialize VTL2 save/restore messages across defined and open statuses.
// Expected: Message categories, IDs, lengths, and unknown statuses survive.
#[test]
fn vtl2_save_restore_messages_preserve_statuses_and_sizes() {
    wire(DevicePlatformSettingsRequestV2::new(), &[1, 2, 18, 0]);
    for raw in [0u16, 1, 2, 3, 0x8877] {
        let status = GuestVtl2SaveRestoreStatus(raw);
        let bytes = raw.to_le_bytes();
        wire(
            SaveGuestVtl2StateRequest::new(status),
            &packet(2, 20, &bytes),
        );
        wire(
            SaveGuestVtl2StateResponse::new(status),
            &packet(3, 20, &bytes),
        );
        wire(
            RestoreGuestVtl2StateRequest::new(status),
            &packet(2, 21, &bytes),
        );
        let host = RestoreGuestVtl2StateHostNotification::new(status);
        wire(host, &packet(1, 5, &bytes));
        let resp_body = [&0x44332211u32.to_le_bytes()[..], &bytes].concat();
        let resp = RestoreGuestVtl2StateResponse::new(0x44332211, status);
        wire(resp, &packet(3, 21, &resp_body));
    }
}

// Test: Serialize generation ID and settings/VTL0 completion notifications.
// Expected: GUID bytes, completion statuses, and error lengths stay exact.
#[test]
fn generation_id_and_completion_notifications_match_wire_layouts() {
    let gen_body = [&[0u8; 4][..], &GUID_BYTES].concat();
    wire(
        UpdateGenerationId::new(GUID_BYTES),
        &packet(4, 1, &gen_body),
    );
    for status in 0u32..=1 {
        let body = [&status.to_le_bytes()[..], &0x44332211u32.to_le_bytes()].concat();
        let mod_msg = ModifyVtl2SettingsCompleteNotification::new(
            ModifyVtl2SettingsStatus(status),
            0x44332211,
        );
        let vtl0_msg = StartVtl0CompleteNotification::new(StartVtl0Status(status), 0x44332211);
        wire(mod_msg, &packet(1, 6, &body));
        wire(vtl0_msg, &packet(1, 7, &body));
    }
}

fn gsp_ciphertext(length: u32, fill: u8) -> GspCiphertextContent {
    GspCiphertextContent {
        length,
        buffer: [fill; 512],
    }
}

// Test: Construct GSP requests with cleartext and two encrypted blobs.
// Expected: Cleartext, both ciphertexts, and flags stay non-overlapping.
#[test]
fn guest_state_protection_preserves_both_encrypted_blobs() {
    wire(GuestStateProtectionByIdRequest::new(), &[1, 2, 9, 0]);
    let clear = std::array::from_fn(|index| index as u8);
    let encrypted = [gsp_ciphertext(3, 0xa5), gsp_ciphertext(5, 0x5a)];
    let flags = GspExtendedStatusFlags::new()
        .with_state_refresh_request(true)
        .with_requires_rpc_server(true);
    let body = [
        &32u32.to_le_bytes()[..],
        &clear,
        &3u32.to_le_bytes(),
        &[0xa5; 512],
        &5u32.to_le_bytes(),
        &[0x5a; 512],
        &17u32.to_le_bytes(),
    ]
    .concat();
    let req = GuestStateProtectionRequest::new(clear, encrypted, flags);
    wire(req, &packet(2, 17, &body));
}

// Test: Serialize VPCI control and binding requests and responses.
// Expected: GUID endianness, operation codes, bindings, and statuses match.
#[test]
fn vpci_control_and_binding_messages_preserve_identity_and_status() {
    for code in 0u32..=3 {
        let body = [&code.to_le_bytes()[..], &GUID_BYTES].concat();
        let req = VpciDeviceControlRequest::new(VpciDeviceControlCode(code), GUID);
        wire(req, &packet(2, 19, &body));
    }
    for status in 0u32..=4 {
        let s = status.to_le_bytes();
        let ctrl = VpciDeviceControlResponse::new(VpciDeviceControlStatus(status));
        let bind = VpciDeviceBindingChangeResponse::new(GUID, VpciDeviceControlStatus(status));
        wire(ctrl, &packet(3, 19, &s));
        wire(bind, &packet(3, 22, &[&GUID_BYTES[..], &s].concat()));
    }
    for binding in [false, true] {
        let req = VpciDeviceBindingChangeRequest::new(GUID, binding);
        wire(
            req,
            &packet(2, 22, &[&GUID_BYTES[..], &[u8::from(binding)]].concat()),
        );
    }
}

// Test: Serialize VGA proxy PCI read/write requests and responses.
// Expected: Register offsets and 32-bit values stay packed in wire order.
#[test]
fn vga_proxy_pci_messages_preserve_offsets_and_values() {
    wire(
        VgaProxyPciReadRequest::new(0x6655),
        &[1, 2, 23, 0, 0x55, 0x66],
    );
    wire(
        VgaProxyPciReadResponse::new(0x44332211),
        &[1, 3, 23, 0, 0x11, 0x22, 0x33, 0x44],
    );
    wire(
        VgaProxyPciWriteRequest::new(0x6655, 0x44332211),
        &[1, 2, 24, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
    );
    wire(VgaProxyPciWriteResponse::new(), &[1, 3, 24, 0]);
}

// Test: Serialize framebuffer map/unmap requests and status responses.
// Expected: Experimental IDs, 64-bit GPA, and status codes stay exact.
#[test]
fn framebuffer_messages_match_wire_layouts() {
    wire(
        MapFramebufferRequest::new(0x8877665544332211),
        &[
            1, 2, 0xff, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        ],
    );
    wire(UnmapFramebufferRequest::new(), &[1, 2, 0xfe, 0xff]);
    for status in 0u32..=1 {
        let s = status.to_le_bytes();
        wire(
            MapFramebufferResponse::new(MapFramebufferStatus(status)),
            &packet(3, 0xffff, &s),
        );
        wire(
            UnmapFramebufferResponse::new(UnmapFramebufferStatus(status)),
            &packet(3, 0xfffe, &s),
        );
    }
}

// Test: Serialize RAM GPA range create and reset requests and responses.
// Expected: 64-bit addresses, ROM flag bit 1, and all status codes match.
#[test]
fn ram_gpa_range_messages_match_wire_layouts() {
    let flags = CreateRamGpaRangeFlags::new().with_rom_mb(true);
    let body = [
        &0x44332211u32.to_le_bytes()[..],
        &0x8877665544332211u64.to_le_bytes(),
        &0x102030405u64.to_le_bytes(),
        &0x60708090au64.to_le_bytes(),
        &2u64.to_le_bytes(),
    ]
    .concat();
    let req = CreateRamGpaRangeRequest::new(
        0x44332211,
        0x8877665544332211,
        0x102030405,
        0x60708090a,
        flags,
    );
    wire(req, &packet(2, 28, &body));
    for status in 0u32..=5 {
        let resp = CreateRamGpaRangeResponse::new(CreateRamGpaRangeStatus(status));
        wire(resp, &packet(3, 28, &status.to_le_bytes()));
    }
    wire(
        ResetRamGpaRangeRequest::new(0x44332211),
        &[1, 2, 29, 0, 0x11, 0x22, 0x33, 0x44],
    );
    wire(ResetRamGpaRangeResponse::new(), &[1, 3, 29, 0]);
}

// Test: Serialize firmware load and battery status notification messages.
// Expected: Statuses, 64-bit offsets, and battery flags match wire offsets.
#[test]
fn firmware_and_battery_messages_match_wire_layouts() {
    let fw_req = LoadFirmwareRequest::new(0x8877665544332211);
    wire(
        fw_req,
        &[1, 2, 30, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
    );
    for status in 0u32..=2 {
        let body = [
            &status.to_le_bytes()[..],
            &0x8877665544332211u64.to_le_bytes(),
        ]
        .concat();
        let resp = LoadFirmwareResponse::new(LoadFirmwareStatus(status), 0x8877665544332211);
        wire(resp, &packet(3, 30, &body));
    }
    let flags = BatteryStatusFlags::new()
        .with_ac_online(true)
        .with_battery_present(true)
        .with_discharging(true);
    let body = [
        &11u32.to_le_bytes()[..],
        &0x44332211u32.to_le_bytes(),
        &0x88776655u32.to_le_bytes(),
        &0xccbbaa99u32.to_le_bytes(),
    ]
    .concat();
    let note = BatteryStatusNotification::new(flags, 0x44332211, 0x88776655, 0xccbbaa99);
    wire(note, &packet(4, 7, &body));
}

// Test: Decode future DPS settings with high feature bits and unknown keys.
// Expected: All 64 feature bits survive precision and toggling one flag keeps
//       all others intact.
#[test]
fn platform_settings_preserve_future_feature_bits_without_numeric_rounding() {
    use crate::dps_json::DevicePlatformSettingsV2Json;
    let raw = (1u64 << 63) | (1u64 << 53) | (1u64 << 30) | 1;
    let mut doc = serde_json::to_value(DevicePlatformSettingsV2Json::default()).unwrap();
    doc["V2"]["Static"]["ManagementVtlFeatures"] = serde_json::json!(raw);
    doc["V2"]["Static"]["FutureHostSetting"] = serde_json::json!({"Enabled": true});
    let mut settings: DevicePlatformSettingsV2Json = serde_json::from_value(doc).unwrap();
    let features = settings.v2.r#static.management_vtl_features;
    assert_eq!(features.into_bits(), raw);
    assert!(features.strict_encryption_policy() && !features.load_firmware_supported());
    settings.v2.r#static.management_vtl_features = features.with_load_firmware_supported(true);
    let wire = serde_json::to_string(&settings).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&wire).unwrap();
    assert_eq!(
        doc["V2"]["Static"]["ManagementVtlFeatures"].as_u64(),
        Some(raw | 2)
    );
    let decoded: DevicePlatformSettingsV2Json = serde_json::from_str(&wire).unwrap();
    let cleared = decoded
        .v2
        .r#static
        .management_vtl_features
        .with_load_firmware_supported(false);
    assert_eq!(cleared.into_bits(), raw);
}
