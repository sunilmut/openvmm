// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for VTL2 settings decoding, envelopes, namespaces, and storage.

use super::*;
use prost::Message;
use schema::ParseError;
use serde_json::Value;
use serde_json::json;
use std::error::Error;
use vtl2_settings_proto as proto;

mod namespaces;
mod storage;

const CONTROLLER: &str = "ca567511-e643-4bef-bf54-f73678e8b7b5";
const BACKING: &str = "3217a48a-c820-4727-8c4c-3e2086aba839";

fn storage_document(controllers: Vec<Value>) -> Value {
    json!({"version": "V1", "dynamic": {"storage_controllers": controllers}})
}

fn controller(protocol: &str, luns: Vec<Value>) -> Value {
    json!({"instance_id": CONTROLLER, "protocol": protocol, "luns": luns})
}

fn device() -> Value {
    json!({"device_type": "NVME", "device_path": BACKING, "sub_device_path": 7})
}

fn read(document: Value) -> Result<Vtl2Settings, ParseError> {
    Vtl2Settings::read_from(&serde_json::to_vec(&document).unwrap(), Default::default())
}

fn assert_validation(document: Value, expected: &[(Vtl2SettingsErrorCode, String)]) {
    let ParseError::Validation(errors) = read(document).unwrap_err() else {
        panic!("expected configuration validation errors");
    };
    assert_eq!(errors.errors.len(), expected.len(), "{errors}");
    for (error, (code, message)) in errors.errors.iter().zip(expected) {
        assert_eq!(error.code(), *code, "{error}");
        let value: Value = serde_json::from_str(&error.to_string()).unwrap();
        assert!(
            value["message"].as_str().unwrap().contains(message),
            "{error}"
        );
    }
}

fn nic_snapshot(settings: &Vtl2Settings) -> Vec<(Guid, Option<Guid>, Option<u16>)> {
    settings
        .dynamic
        .nic_devices
        .iter()
        .map(|nic| {
            (
                nic.instance_id,
                nic.subordinate_instance_id,
                nic.max_sub_channels,
            )
        })
        .collect()
}

fn assert_settings_preserved(parsed: &Vtl2Settings, original: &Vtl2Settings) {
    assert_eq!(
        parsed.fixed.scsi_sub_channels,
        original.fixed.scsi_sub_channels
    );
    assert_eq!(parsed.fixed.io_ring_size, original.fixed.io_ring_size);
    assert_eq!(
        parsed.fixed.max_bounce_buffer_pages,
        original.fixed.max_bounce_buffer_pages
    );
    assert_eq!(
        parsed.dynamic.ide_controller,
        original.dynamic.ide_controller
    );
    assert_eq!(
        parsed.dynamic.scsi_controllers,
        original.dynamic.scsi_controllers
    );
    assert_eq!(
        parsed.dynamic.nvme_controllers,
        original.dynamic.nvme_controllers
    );
}

fn strip_error_locations(errors: &Vtl2SettingsErrorInfoVec) -> Vec<Value> {
    errors
        .to_string()
        .lines()
        .map(|line| {
            let mut value: Value = serde_json::from_str(line).unwrap();
            assert!(!value["file_name"].as_str().unwrap().is_empty());
            assert!(value["line"].as_u64().unwrap() > 0);
            value.as_object_mut().unwrap().remove("file_name");
            value.as_object_mut().unwrap().remove("line");
            value
        })
        .collect()
}

// Test: Decode truncated JSON and protobuf at the public config boundary.
// Expected: Caller gets the original encoding-specific error and source.
#[test]
fn malformed_encodings_retain_their_error_type_and_source() {
    let json = Vtl2Settings::read_from(b" \r\n\x7b", Default::default()).unwrap_err();
    assert!(matches!(json, ParseError::Json(_)));
    assert!(json.source().unwrap().to_string().contains("EOF"));
    let protobuf = Vtl2Settings::read_from(&[0x0a, 3, b'A'], Default::default()).unwrap_err();
    assert!(matches!(protobuf, ParseError::Protobuf(_)));
    assert!(protobuf.source().is_some());
}

fn bad_envelope_doc() -> proto::Vtl2Settings {
    proto::Vtl2Settings {
        version: 99,
        fixed: Some(Default::default()),
        namespace_settings: vec![
            proto::Vtl2SettingsChunk {
                namespace: "Future".into(),
                settings: vec![1],
            },
            proto::Vtl2SettingsChunk {
                namespace: "NetworkDevice".into(),
                settings: vec![],
            },
        ],
        ..Default::default()
    }
}

// Test: Reject an unsupported version, unknown namespace, and empty chunk.
// Expected: All three wire error IDs and messages survive JSON-line formatting.
#[test]
fn envelope_errors_accumulate_with_stable_host_diagnostics() {
    let bytes = bad_envelope_doc().encode_to_vec();
    let ParseError::Validation(errors) =
        Vtl2Settings::read_from(&bytes, Default::default()).unwrap_err()
    else {
        panic!("expected validation errors");
    };
    assert_eq!(
        strip_error_locations(&errors),
        [
            json!({"error_id": "Configuration.UnsupportedSchemaVersion",
                "message": "unsupported schema version 0x63"}),
            json!({"error_id": "Configuration.UnsupportedSchemaNamespace",
                "message": "unsupported schema namespace Future"}),
            json!({"error_id": "Configuration.EmptyNamespaceChunk",
                "message": "empty namespace settings chunk NetworkDevice"}),
        ]
    );
}

// Test: Decode an empty protobuf and an unknown group starting with '{'.
// Expected: Both act as no-op updates, preserving existing devices and options.
#[test]
fn protobuf_json_detection_fallback_preserves_the_previous_configuration() {
    let scsi = controller("SCSI", vec![json!({"location": 63, "is_dvd": true})]);
    let mut original = read(storage_document(vec![scsi])).unwrap();
    original.fixed.scsi_sub_channels = 17;
    original.fixed.io_ring_size = 64;
    original.fixed.max_bounce_buffer_pages = Some(1024);
    original.dynamic.nic_devices = vec![NicDevice {
        instance_id: CONTROLLER.parse().unwrap(),
        subordinate_instance_id: Some(BACKING.parse().unwrap()),
        max_sub_channels: Some(9),
    }];
    // Field 15's start/end group keys are 0x7b/0x7c. The message is valid
    // protobuf, while its leading '{' initially selects the JSON decoder.
    for bytes in [&[][..], &[0x7b, 0x7c][..]] {
        let parsed = Vtl2Settings::read_from(bytes, original.clone()).unwrap();
        assert_settings_preserved(&parsed, &original);
        assert_eq!(nic_snapshot(&parsed), nic_snapshot(&original));
    }
}
