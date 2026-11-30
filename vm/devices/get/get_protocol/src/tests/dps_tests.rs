// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::dps_json::*;
use serde_json::Value;
use serde_json::json;
use test_with_tracing::test;

fn sample() -> Value {
    serde_json::from_slice(include_bytes!("../dps_test_json.json")).unwrap()
}

// Test: Decode an empty legacy section, omit compatibility fields, then remove
//       mandatory V2 fields one at a time from an otherwise valid document.
// Expected: Legacy fields default, but required modern fields remain required.
#[test]
fn legacy_defaults_do_not_relax_required_v2_fields() {
    let mut document = sample();
    document["V1"] = json!({});
    document["V2"]["Static"]
        .as_object_mut()
        .unwrap()
        .remove("Vtl2Settings");
    let decoded: DevicePlatformSettingsV2Json = serde_json::from_value(document.clone()).unwrap();
    assert!(!decoded.v1.secure_boot_enabled);
    assert_eq!(decoded.v1.bios_guid, guid::Guid::ZERO);
    assert!(decoded.v1.serial_number.is_empty());
    assert!(matches!(
        decoded.v1.secure_boot_template_id,
        HclSecureBootTemplateId::None
    ));
    assert!(!decoded.v1.com2.debugger_mode);
    assert!(decoded.v2.r#static.vtl2_settings.is_none());
    assert_eq!(decoded.v2.r#static.management_vtl_features.into_bits(), 0);

    for (parent, field) in [
        ("", "V1"),
        ("", "V2"),
        ("/V2", "Static"),
        ("/V2", "Dynamic"),
        ("/V2/Static", "LegacyMemoryMap"),
        ("/V2/Static", "MemoryProtectionMode"),
        ("/V2/Static", "Smbios"),
        ("/V2/Static/Smbios", "SystemSKUNumber"),
        ("/V2/Dynamic", "GenerationIdLow"),
        ("/V2/Dynamic", "GenerationIdHigh"),
        ("/V2/Dynamic", "IsServicingScenario"),
        ("/V2/Dynamic/Smbios", "ProcessorID"),
        ("/V2/Dynamic/Smbios", "ProcessorManufacturer"),
    ] {
        let mut missing = document.clone();
        missing
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(field);
        let error = serde_json::from_value::<DevicePlatformSettingsV2Json>(missing)
            .unwrap_err()
            .to_string();
        assert!(error.contains(field), "{parent}/{field}: {error}");
    }
}

// Test: Decode and re-encode independent GUID/base64 fixtures, exact-width
//       integers and non-default policy names, including null/empty options.
// Expected: Binary bytes and PascalCase aliases survive without string or
//       integer coercion; absent, null and empty optional data stay distinct.
#[test]
fn binary_guid_aliases_and_policy_names_match_json_contract() {
    let mut document = sample();
    document["V1"]["Com1"] = json!({"EnablePort": true});
    document["V2"]["Static"]["VpciInstanceFilter"] = json!("00112233-4455-6677-8899-aabbccddeeff");
    document["V2"]["Static"]["Vtl2Settings"] = json!("AP+Afg==");
    document["V2"]["Static"]["Smbios"]["SystemSKUNumber"] = json!("SKU-119");
    document["V2"]["Static"]["PcatBootDeviceOrder"] =
        json!(["Network", "HardDrive", "Optical", "Floppy"]);
    document["V2"]["Static"]["GuestStateLifetime"] = json!("Ephemeral");
    document["V2"]["Static"]["GuestStateEncryptionPolicy"] = json!("HardwareSealing");
    document["V2"]["Static"]["HardwareSealingPolicyId"] = json!("Signer");
    document["V2"]["Static"]["EfiDiagnosticsLogLevel"] = json!(0x88776655u32);
    document["V2"]["Dynamic"]["Smbios"]["ProcessorManufacturer"] = json!("QQBC/w==");
    document["V2"]["Dynamic"]["Smbios"]["ProcessorVersion"] = json!("gA==");
    document["V2"]["Dynamic"]["Smbios"]["ProcessorID"] = json!(u64::MAX);
    document["V2"]["Dynamic"]["AcpiTables"] = json!(["", "AP8="]);
    let decoded: DevicePlatformSettingsV2Json = serde_json::from_value(document).unwrap();
    assert!(decoded.v1.com1.enable_port);
    assert!(!decoded.v1.com1.debugger_mode);
    assert_eq!(
        decoded.v2.r#static.vpci_instance_filter,
        Some(guid::guid!("00112233-4455-6677-8899-aabbccddeeff"))
    );
    assert_eq!(
        decoded.v2.r#static.vtl2_settings.as_deref(),
        Some([0, 255, 128, 126].as_slice())
    );
    assert_eq!(
        decoded.v2.dynamic.smbios.processor_manufacturer,
        b"A\0B\xff"
    );
    assert_eq!(decoded.v2.dynamic.smbios.processor_version, [128]);
    assert_eq!(decoded.v2.dynamic.smbios.processor_id, u64::MAX);
    assert_eq!(decoded.v2.dynamic.acpi_tables, [vec![], vec![0, 255]]);
    assert_eq!(decoded.v2.r#static.smbios.system_sku_number, "SKU-119");
    assert!(matches!(
        decoded.v2.r#static.pcat_boot_device_order,
        Some([
            PcatBootDevice::Network,
            PcatBootDevice::HardDrive,
            PcatBootDevice::Optical,
            PcatBootDevice::Floppy
        ])
    ));
    assert!(matches!(
        decoded.v2.r#static.guest_state_lifetime,
        GuestStateLifetime::Ephemeral
    ));
    assert!(matches!(
        decoded.v2.r#static.guest_state_encryption_policy,
        GuestStateEncryptionPolicy::HardwareSealing
    ));
    assert!(matches!(
        decoded.v2.r#static.hardware_sealing_policy_id,
        HardwareSealingPolicy::Signer
    ));
    assert_eq!(decoded.v2.r#static.efi_diagnostics_log_level.0, 0x88776655);
    let encoded = serde_json::to_value(decoded).unwrap();
    assert_eq!(
        encoded["V2"]["Static"]["VpciInstanceFilter"],
        "00112233-4455-6677-8899-aabbccddeeff"
    );
    assert_eq!(encoded["V2"]["Static"]["Vtl2Settings"], "AP+Afg==");
    assert_eq!(
        encoded["V2"]["Static"]["Smbios"]["SystemSKUNumber"],
        "SKU-119"
    );
    assert!(
        encoded["V2"]["Static"]["Smbios"]
            .get("SystemSkuNumber")
            .is_none()
    );
    assert_eq!(
        encoded["V2"]["Static"]["GuestStateEncryptionPolicy"],
        "HardwareSealing"
    );
    assert_eq!(encoded["V2"]["Static"]["HardwareSealingPolicyId"], "Signer");
    assert_eq!(
        encoded["V2"]["Dynamic"]["Smbios"]["ProcessorID"],
        json!(u64::MAX)
    );
    assert!(
        encoded["V2"]["Dynamic"]["Smbios"]
            .get("ProcessorId")
            .is_none()
    );
    assert_eq!(
        encoded["V2"]["Dynamic"]["Smbios"]["ProcessorManufacturer"],
        "QQBC/w=="
    );
    assert_eq!(encoded["V2"]["Dynamic"]["AcpiTables"], json!(["", "AP8="]));

    for (value, expected) in [(Value::Null, None), (json!(""), Some(Vec::new()))] {
        let mut document = sample();
        document["V2"]["Static"]["Vtl2Settings"] = value;
        let decoded: DevicePlatformSettingsV2Json = serde_json::from_value(document).unwrap();
        assert_eq!(decoded.v2.r#static.vtl2_settings, expected);
    }
}

// Test: Supply malformed GUID/base64 data, invalid enum names, wrong JSON
//       types and out-of-range integers to otherwise valid host settings.
// Expected: Schema decoding returns errors instead of coercing or defaulting
//       invalid values; compatibility defaults apply only to omitted fields.
#[test]
fn malformed_host_fields_are_rejected_without_coercion() {
    for (path, value) in [
        ("/V1/BiosGuid", json!("not-a-guid")),
        ("/V1/BiosGuid", Value::Null),
        ("/V1/SecureBootTemplateId", json!("FutureTemplate")),
        ("/V2/Static/VpciInstanceFilter", json!("")),
        ("/V2/Static/Vtl2Settings", json!("%%%=")),
        ("/V2/Static/MemoryProtectionMode", json!(256)),
        ("/V2/Static/ManagementVtlFeatures", json!(-1)),
        ("/V2/Static/GuestStateLifetime", json!("FutureLifetime")),
        ("/V2/Static/PcatBootDeviceOrder", json!(["Network"])),
        ("/V2/Static/HardwareSealingPolicyId", json!("Unknown")),
        ("/V2/Dynamic/NvdimmCount", json!(65536)),
        ("/V2/Dynamic/GenerationIdHigh", json!(-1)),
        ("/V2/Dynamic/GenerationIdLow", json!("123")),
        ("/V2/Dynamic/IsServicingScenario", json!(1)),
        ("/V2/Dynamic/Smbios/ProcessorManufacturer", json!("%%%=")),
        ("/V2/Dynamic/Smbios/ProcessorVersion", Value::Null),
        ("/V2/Dynamic/AcpiTables", json!(["AP8=", "%%%="])),
    ] {
        let mut document = sample();
        // Some compatibility fields are absent from this older fixture.
        let (parent, key) = path.rsplit_once('/').unwrap();
        document.pointer_mut(parent).unwrap()[key] = value;
        assert!(
            serde_json::from_value::<DevicePlatformSettingsV2Json>(document).is_err(),
            "{path}"
        );
    }
}
