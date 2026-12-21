// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for network namespace updates and validation.

use super::*;
use prost::Message;

fn chunk(namespace: &str, settings: Value) -> proto::Vtl2SettingsChunk {
    proto::Vtl2SettingsChunk {
        namespace: namespace.into(),
        settings: serde_json::to_vec(&settings).unwrap(),
    }
}

fn network_only_update_doc() -> proto::Vtl2Settings {
    proto::Vtl2Settings {
        namespace_settings: vec![
            chunk(
                "NetworkDevice",
                json!({"nic_devices": [
                    {"instance_id": CONTROLLER, "max_sub_channels": 8},
                    {"instance_id": BACKING},
                ]}),
            ),
            chunk(
                "NetworkAcceleration",
                json!({"nic_acceleration": [
                    {"instance_id": CONTROLLER, "subordinate_instance_id": BACKING},
                    {"instance_id": "00000000-0000-0000-0000-000000000001",
                        "subordinate_instance_id": BACKING},
                ]}),
            ),
        ],
        ..Default::default()
    }
}

fn settings_with_paired_nics() -> Vtl2Settings {
    let mut original = read(storage_document(vec![controller("SCSI", vec![])])).unwrap();
    original.fixed.io_ring_size = 128;
    original.fixed.scsi_sub_channels = 7;
    original.fixed.max_bounce_buffer_pages = Some(2048);
    original.dynamic.nic_devices = [(CONTROLLER, 4), (BACKING, 12)]
        .map(|(id, channels)| NicDevice {
            instance_id: id.parse().unwrap(),
            subordinate_instance_id: Some(BACKING.parse().unwrap()),
            max_sub_channels: Some(channels),
        })
        .into();
    original
}

// Test: Apply device and acceleration namespaces without a base update.
// Expected: NICs update as requested; storage and fixed settings survive.
#[test]
fn network_only_updates_preserve_storage_and_ignore_unlisted_acceleration() {
    let mut original = read(storage_document(vec![controller("SCSI", vec![])])).unwrap();
    original.fixed.scsi_sub_channels = 19;
    original.fixed.io_ring_size = 128;
    original.fixed.max_bounce_buffer_pages = Some(4096);
    let bytes = network_only_update_doc().encode_to_vec();
    let parsed = Vtl2Settings::read_from(&bytes, original.clone()).unwrap();
    assert_settings_preserved(&parsed, &original);
    let ctrl: Guid = CONTROLLER.parse().unwrap();
    let back: Guid = BACKING.parse().unwrap();
    assert_eq!(
        nic_snapshot(&parsed),
        [(ctrl, Some(back), Some(8)), (back, None, None)]
    );
}

fn invalid_network_ids_doc() -> proto::Vtl2Settings {
    proto::Vtl2Settings {
        namespace_settings: vec![
            chunk(
                "NetworkDevice",
                json!({"nic_devices": [{"instance_id": "bad-device"}]}),
            ),
            chunk(
                "NetworkAcceleration",
                json!({"nic_acceleration": [
                    {"instance_id": "bad-acceleration", "subordinate_instance_id": BACKING},
                    {"instance_id": CONTROLLER, "subordinate_instance_id": "bad-pair"},
                ]}),
            ),
        ],
        ..Default::default()
    }
}

// Test: Supply bad instance IDs in each network namespace, including pairs.
// Expected: All invalid NICs report errors and parsing continues across chunks.
#[test]
fn invalid_network_ids_accumulate_across_namespaces() {
    let bytes = invalid_network_ids_doc().encode_to_vec();
    let ParseError::Validation(errors) =
        Vtl2Settings::read_from(&bytes, Default::default()).unwrap_err()
    else {
        panic!("expected validation errors");
    };
    let expected = ["bad-device", "bad-acceleration", "bad-pair"];
    assert_eq!(errors.errors.len(), expected.len());
    for (error, bad_id) in errors.errors.iter().zip(expected) {
        assert_eq!(error.code(), Vtl2SettingsErrorCode::InvalidInstanceId);
        let value: Value = serde_json::from_str(&error.to_string()).unwrap();
        let msg = value["message"].as_str().unwrap();
        assert!(msg.starts_with(&format!("invalid instance ID '{bad_id}':")));
    }
}

// Test: Put malformed JSON inside a valid protobuf namespace envelope.
// Expected: The nested JSON decode error is returned with no partial update.
#[test]
fn malformed_nested_namespace_preserves_the_decode_error() {
    for namespace in ["Base", "NetworkDevice", "NetworkAcceleration"] {
        let document = proto::Vtl2Settings {
            namespace_settings: vec![proto::Vtl2SettingsChunk {
                namespace: namespace.into(),
                settings: b"\x7b".to_vec(),
            }],
            ..Default::default()
        };
        assert!(matches!(
            Vtl2Settings::read_from(&document.encode_to_vec(), Default::default()),
            Err(ParseError::Json(_))
        ));
    }
}

// Test: Clear one NIC's acceleration with a zero GUID without a device chunk.
// Expected: Only its pairing clears; peer pairing, order, and limits survive.
#[test]
fn acceleration_only_update_clears_one_pairing_without_replacing_peers() {
    let original = settings_with_paired_nics();
    let document = proto::Vtl2Settings {
        namespace_settings: vec![chunk(
            "NetworkAcceleration",
            json!({"nic_acceleration": [{
                "instance_id": CONTROLLER,
                "subordinate_instance_id": "00000000-0000-0000-0000-000000000000",
            }]}),
        )],
        ..Default::default()
    };
    let ctrl: Guid = CONTROLLER.parse().unwrap();
    let back: Guid = BACKING.parse().unwrap();
    for bytes in [
        serde_json::to_vec(&document).unwrap(),
        document.encode_to_vec(),
    ] {
        let parsed = Vtl2Settings::read_from(&bytes, original.clone()).unwrap();
        assert_settings_preserved(&parsed, &original);
        assert_eq!(
            nic_snapshot(&parsed),
            [(ctrl, None, Some(4)), (back, Some(back), Some(12))]
        );
    }
}
