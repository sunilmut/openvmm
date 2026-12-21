// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Device platform settings JSON schema, alias, and rejection unit tests.

use crate::dps_json::*;
use serde_json::Value;
use serde_json::json;

const REQUIRED_V2_FIELDS: &[(&str, &str)] = &[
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
];

fn sample() -> Value {
    serde_json::from_slice(include_bytes!("../dps_test_json.json")).unwrap()
}

fn populated_policy_document() -> Value {
    let mut doc = sample();
    doc["V1"]["Com1"] = json!({"EnablePort": true});
    doc["V2"]["Static"]["VpciInstanceFilter"] = json!("00112233-4455-6677-8899-aabbccddeeff");
    doc["V2"]["Static"]["Vtl2Settings"] = json!("AP+Afg==");
    doc["V2"]["Static"]["Smbios"]["SystemSKUNumber"] = json!("SKU-119");
    doc["V2"]["Static"]["PcatBootDeviceOrder"] =
        json!(["Network", "HardDrive", "Optical", "Floppy"]);
    doc["V2"]["Static"]["GuestStateLifetime"] = json!("Ephemeral");
    doc["V2"]["Static"]["GuestStateEncryptionPolicy"] = json!("HardwareSealing");
    doc["V2"]["Static"]["HardwareSealingPolicyId"] = json!("Signer");
    doc["V2"]["Static"]["EfiDiagnosticsLogLevel"] = json!(0x88776655u32);
    doc["V2"]["Dynamic"]["Smbios"]["ProcessorManufacturer"] = json!("QQBC/w==");
    doc["V2"]["Dynamic"]["Smbios"]["ProcessorVersion"] = json!("gA==");
    doc["V2"]["Dynamic"]["Smbios"]["ProcessorID"] = json!(u64::MAX);
    doc["V2"]["Dynamic"]["AcpiTables"] = json!(["", "AP8="]);
    doc
}

// Test: Decode the legacy sample including its unknown SMBIOS field.
// Expected: GUIDs, defaults, binary CPU strings, and lock string survive.
#[test]
fn legacy_sample_fields_decode_with_expected_values() {
    let s: DevicePlatformSettingsV2Json =
        serde_json::from_slice(include_bytes!("../dps_test_json.json")).unwrap();
    assert!(s.v1.secure_boot_enabled && s.v1.enable_tpm);
    assert!(matches!(
        s.v1.secure_boot_template_id,
        HclSecureBootTemplateId::MicrosoftWindows
    ));
    assert_eq!(
        s.v1.bios_guid,
        guid::guid!("ffdbb77b-5760-4bc4-887c-cea7d5acc551")
    );
    assert!(!s.v1.enable_battery && !s.v1.com1.enable_port);
    assert_eq!(
        s.v2.dynamic.smbios.processor_manufacturer,
        b"Intel            \0"
    );
    assert_eq!(s.v2.dynamic.generation_id_low, 9815980333326143000);
    assert_eq!(s.v2.dynamic.generation_id_high, 12244943675700015000);
    assert_eq!(s.v2.dynamic.smbios.max_speed, 4000);
    assert!(s.v2.r#static.measure_additional_pcrs);
    assert_eq!(
        s.v2.r#static.smbios.bios_lock_string,
        "12345678901234567890123456789012"
    );
}

// Test: Decode the VTL2 settings sample and verify nested JSON and defaults.
// Expected: Base64 VTL2 document decodes cleanly; omitted options default.
#[test]
fn vtl2_settings_sample_decodes_nested_document_and_defaults() {
    let s: DevicePlatformSettingsV2Json =
        serde_json::from_slice(include_bytes!("../dps_test_json_with_vtl2settings.json")).unwrap();
    let raw = s.v2.r#static.vtl2_settings.as_deref().unwrap();
    let doc: Value = serde_json::from_slice(raw).unwrap();
    assert_eq!(doc["version"], "V1");
    assert_eq!(doc["fixed"]["with_vmbus"], true);
    assert_eq!(doc["fixed"]["with_vmbus_relay"], true);
    assert!(s.v2.r#static.vpci_instance_filter.is_none());
    assert!(s.v2.dynamic.acpi_tables.is_empty());
    assert!(!s.v2.r#static.default_boot_always_attempt);
    assert!(matches!(
        s.v2.r#static.guest_state_lifetime,
        GuestStateLifetime::Default
    ));
    assert!(matches!(
        s.v2.r#static.guest_state_encryption_policy,
        GuestStateEncryptionPolicy::Auto
    ));
    assert!(matches!(
        s.v2.r#static.hardware_sealing_policy_id,
        HardwareSealingPolicy::None
    ));
}

// Test: Empty V1 and omit Vtl2Settings, then remove mandatory V2 fields.
// Expected: V1 fields default; removing any required V2 field fails by name.
#[test]
fn legacy_defaults_do_not_relax_required_v2_fields() {
    let mut doc = sample();
    doc["V1"] = json!({});
    doc["V2"]["Static"]
        .as_object_mut()
        .unwrap()
        .remove("Vtl2Settings");
    let d: DevicePlatformSettingsV2Json = serde_json::from_value(doc.clone()).unwrap();
    assert!(!d.v1.secure_boot_enabled && d.v1.bios_guid == guid::Guid::ZERO);
    assert!(d.v1.serial_number.is_empty() && !d.v1.com2.debugger_mode);
    assert!(matches!(
        d.v1.secure_boot_template_id,
        HclSecureBootTemplateId::None
    ));
    assert!(d.v2.r#static.vtl2_settings.is_none());
    assert_eq!(d.v2.r#static.management_vtl_features.into_bits(), 0);
    for &(parent, field) in REQUIRED_V2_FIELDS {
        let mut missing = doc.clone();
        missing
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(field);
        let err = serde_json::from_value::<DevicePlatformSettingsV2Json>(missing).unwrap_err();
        assert!(err.to_string().contains(field), "{parent}/{field}: {err}");
    }
}

// Test: Decode binary base64, GUID, and u64 fields from a populated DPS doc.
// Expected: All parsed values retain exact bytes without coercion.
#[test]
fn binary_guid_and_smbios_fields_decode_exact_values() {
    let d: DevicePlatformSettingsV2Json =
        serde_json::from_value(populated_policy_document()).unwrap();
    assert!(d.v1.com1.enable_port && !d.v1.com1.debugger_mode);
    assert_eq!(
        d.v2.r#static.vpci_instance_filter,
        Some(guid::guid!("00112233-4455-6677-8899-aabbccddeeff"))
    );
    assert_eq!(
        d.v2.r#static.vtl2_settings.as_deref(),
        Some([0, 255, 128, 126].as_slice())
    );
    assert_eq!(d.v2.dynamic.smbios.processor_manufacturer, b"A\0B\xff");
    assert_eq!(d.v2.dynamic.smbios.processor_version, [128]);
    assert_eq!(d.v2.dynamic.smbios.processor_id, u64::MAX);
    assert_eq!(d.v2.dynamic.acpi_tables, [vec![], vec![0, 255]]);
    assert_eq!(d.v2.r#static.smbios.system_sku_number, "SKU-119");
}

// Test: Decode non-default policy enums and log level from a populated DPS doc.
// Expected: Boot order, lifetime, encryption, sealing, and log level match.
#[test]
fn non_default_policy_names_decode_exact_variants() {
    let d: DevicePlatformSettingsV2Json =
        serde_json::from_value(populated_policy_document()).unwrap();
    assert!(matches!(
        d.v2.r#static.pcat_boot_device_order,
        Some([
            PcatBootDevice::Network,
            PcatBootDevice::HardDrive,
            PcatBootDevice::Optical,
            PcatBootDevice::Floppy,
        ])
    ));
    assert!(matches!(
        d.v2.r#static.guest_state_lifetime,
        GuestStateLifetime::Ephemeral
    ));
    assert!(matches!(
        d.v2.r#static.guest_state_encryption_policy,
        GuestStateEncryptionPolicy::HardwareSealing
    ));
    assert!(matches!(
        d.v2.r#static.hardware_sealing_policy_id,
        HardwareSealingPolicy::Signer
    ));
    assert_eq!(d.v2.r#static.efi_diagnostics_log_level.0, 0x88776655);
}

// Test: Re-encode decoded DPS settings and distinguish null vs empty options.
// Expected: Canonical PascalCase field names and base64 encodings survive.
#[test]
fn encoded_dps_preserves_pascal_aliases_and_null_vs_empty_options() {
    let d: DevicePlatformSettingsV2Json =
        serde_json::from_value(populated_policy_document()).unwrap();
    let enc = serde_json::to_value(d).unwrap();
    let (st, dy) = (&enc["V2"]["Static"], &enc["V2"]["Dynamic"]);
    assert_eq!(
        st["VpciInstanceFilter"],
        "00112233-4455-6677-8899-aabbccddeeff"
    );
    assert_eq!(st["Vtl2Settings"], "AP+Afg==");
    assert_eq!(st["Smbios"]["SystemSKUNumber"], "SKU-119");
    assert!(st["Smbios"].get("SystemSkuNumber").is_none());
    assert_eq!(st["GuestStateEncryptionPolicy"], "HardwareSealing");
    assert_eq!(st["HardwareSealingPolicyId"], "Signer");
    assert_eq!(dy["Smbios"]["ProcessorID"], json!(u64::MAX));
    assert!(dy["Smbios"].get("ProcessorId").is_none());
    assert_eq!(dy["Smbios"]["ProcessorManufacturer"], "QQBC/w==");
    assert_eq!(dy["AcpiTables"], json!(["", "AP8="]));
    for (value, expected) in [(Value::Null, None), (json!(""), Some(Vec::new()))] {
        let mut doc = sample();
        doc["V2"]["Static"]["Vtl2Settings"] = value;
        let d: DevicePlatformSettingsV2Json = serde_json::from_value(doc).unwrap();
        assert_eq!(d.v2.r#static.vtl2_settings, expected);
    }
}

fn malformed_cases() -> Vec<(&'static str, Value)> {
    vec![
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
    ]
}

// Test: Supply bad GUID/base64, unknown enums, wrong types, and overflows.
// Expected: Deserialization fails with a data error rather than coercing.
#[test]
fn malformed_host_fields_are_rejected_without_coercion() {
    for (path, value) in malformed_cases() {
        let mut doc = sample();
        let (parent, key) = path.rsplit_once('/').unwrap();
        doc.pointer_mut(parent).unwrap()[key] = value;
        let err = serde_json::from_value::<DevicePlatformSettingsV2Json>(doc).unwrap_err();
        assert!(err.is_data(), "{path}: expected data error, got {err}");
    }
}
