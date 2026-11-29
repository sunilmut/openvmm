// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Underhill configuration schema
//!
//! Generic schema structs and functions

use self::v1::NAMESPACE_BASE;
use self::v1::NAMESPACE_NETWORK_ACCELERATION;
use self::v1::NAMESPACE_NETWORK_DEVICE;
use crate::Vtl2SettingsErrorInfoVec;
use crate::errors::ParseErrors;
use crate::errors::ParseErrorsBase;
use crate::errors::ParseResultExt;
use crate::errors::ParsingStopped;
use thiserror::Error;
use vtl2_settings_proto::*;

mod v1;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("json parsing failed")]
    Json(#[source] serde_json::Error),
    #[error("protobuf parsing failed")]
    Protobuf(#[source] prost::DecodeError),
    #[error("validation failed")]
    Validation(#[source] Vtl2SettingsErrorInfoVec),
}

enum ParseErrorInner {
    Parse(ParseError),
    Validation(ParsingStopped),
}

impl From<ParseError> for ParseErrorInner {
    fn from(value: ParseError) -> Self {
        ParseErrorInner::Parse(value)
    }
}

impl From<ParsingStopped> for ParseErrorInner {
    fn from(value: ParsingStopped) -> Self {
        ParseErrorInner::Validation(value)
    }
}

impl crate::Vtl2Settings {
    /// Reads the settings from either a JSON- or protobuf-encoded schema.
    pub fn read_from(
        data: &[u8],
        old_settings: crate::Vtl2Settings,
    ) -> Result<crate::Vtl2Settings, ParseError> {
        let mut base = ParseErrorsBase::new();
        let mut errors = base.root();
        match Self::read_from_inner(data, old_settings, &mut errors) {
            Ok(v) => {
                base.result().map_err(ParseError::Validation)?;
                Ok(v)
            }
            Err(ParseErrorInner::Parse(err)) => Err(err),
            Err(ParseErrorInner::Validation(err)) => {
                Err::<(), _>(err).collect_error(&mut errors);
                Err(ParseError::Validation(base.result().unwrap_err()))
            }
        }
    }

    fn read_from_inner(
        data: &[u8],
        old_settings: crate::Vtl2Settings,
        errors: &mut ParseErrors<'_>,
    ) -> Result<crate::Vtl2Settings, ParseErrorInner> {
        let mut old_settings = old_settings;

        let decoded: Vtl2Settings = Self::read(data)?;

        let mut has_base: bool = decoded.fixed.is_some() || decoded.dynamic.is_some();

        // backwards compatibility
        if has_base {
            v1::validate_version(decoded.version, errors)?;
        }

        let mut fixed = decoded.fixed.unwrap_or_default().parse(errors)?;
        let mut dynamic = decoded.dynamic.unwrap_or_default().parse(errors)?;

        let mut nic_devices: Option<Vec<crate::NicDevice>> = None;
        let mut nic_acceleration: Option<Vec<crate::NicDevice>> = None;

        for chunk in &decoded.namespace_settings {
            if chunk.settings.is_empty() {
                errors.push(v1::Error::EmptyNamespaceChunk(chunk.namespace.as_ref()));
            }
            match chunk.namespace.as_str() {
                NAMESPACE_BASE => {
                    has_base = true;
                    let base: Vtl2SettingsBase = Self::read(&chunk.settings)?;
                    v1::validate_version(base.version, errors)?;
                    fixed = base.fixed.unwrap_or_default().parse(errors)?;
                    dynamic = base.dynamic.unwrap_or_default().parse(errors)?;
                }
                NAMESPACE_NETWORK_DEVICE => {
                    let settings: Vtl2SettingsNetworkDevice = Self::read(&chunk.settings)?;
                    nic_devices = Some(
                        settings
                            .nic_devices
                            .iter()
                            .flat_map(|v| v.parse(errors).collect_error(errors))
                            .collect(),
                    );
                }
                NAMESPACE_NETWORK_ACCELERATION => {
                    let settings: Vtl2SettingsNetworkAcceleration = Self::read(&chunk.settings)?;
                    nic_acceleration = Some(
                        settings
                            .nic_acceleration
                            .iter()
                            .flat_map(|v| v.parse(errors).collect_error(errors))
                            .collect(),
                    );
                }
                _ => {
                    errors.push(v1::Error::UnsupportedSchemaNamespace(
                        chunk.namespace.as_ref(),
                    ));
                }
            }
        }

        // NAMESPACE_BASE
        if has_base {
            old_settings.fixed = fixed;
            let old_nic_devices = std::mem::take(&mut old_settings.dynamic.nic_devices);
            old_settings.dynamic = dynamic;
            // If new network information is not present, do nothing. This handles the
            // case where the base namespace is modified for non-networking reasons
            // (e.g. storage), without adding current network information.
            if old_settings.dynamic.nic_devices.is_empty() && nic_devices.is_none() {
                old_settings.dynamic.nic_devices = old_nic_devices;
            }
        }

        // NAMESPACE_NETWORK_DEVICE
        if let Some(nic_devices) = nic_devices {
            old_settings.dynamic.nic_devices = nic_devices;
        }

        // NAMESPACE_NETWORK_ACCELERATION
        if let Some(nic_acceleration) = nic_acceleration {
            // From the nic acceleration namespace, only process those instances which were
            // originally specified.
            for acc in nic_acceleration.iter() {
                for nic in old_settings.dynamic.nic_devices.iter_mut() {
                    if nic.instance_id == acc.instance_id {
                        nic.subordinate_instance_id = acc.subordinate_instance_id;
                        break;
                    }
                }
            }
        }

        Ok(old_settings)
    }

    fn read<'a, T>(data: &'a [u8]) -> Result<T, ParseError>
    where
        T: Default,
        T: prost::Message,
        T: serde::Deserialize<'a>,
    {
        // Detect JSON vs. protobuf by looking for an opening
        // brace by skipping whitespaces. This is mostly safe* (see below) because
        // we reserve the protobuf field numbers that would conflict with this detection.
        let idx = data.iter().position(|&b| !b.is_ascii_whitespace());
        let is_json = match idx {
            Some(idx) => data[idx] == b'{',
            None => false,
        };
        let decoded: T = if is_json {
            // *: in very rare cases, the message might be protobuf but
            // LEN-encoded with a length of exactly 0x7b aka '{' which
            // will take this branch and cause a failure. To address this,
            // if the JSON parse fails attempt a protobuf parse before failing.
            // Preserve the original JSON parse error to return in case the
            // protobuf parse fails.
            match serde_json::from_slice(data).map_err(ParseError::Json) {
                Ok(json) => json,
                Err(json_parse_err) => {
                    match prost::Message::decode(data).map_err(ParseError::Protobuf) {
                        Ok(protobuf) => protobuf,
                        Err(_) => return Err(json_parse_err),
                    }
                }
            }
        } else {
            prost::Message::decode(data).map_err(ParseError::Protobuf)?
        };

        Ok(decoded)
    }
}

impl Default for crate::Vtl2SettingsFixed {
    fn default() -> Self {
        Vtl2SettingsFixed::default()
            .parse(&mut ParseErrorsBase::new().root())
            .unwrap()
    }
}

impl Default for crate::Vtl2SettingsDynamic {
    fn default() -> Self {
        Vtl2SettingsDynamic::default()
            .parse(&mut ParseErrorsBase::new().root())
            .unwrap()
    }
}

/// Convert scheme structs to config structs.
pub(crate) trait ParseSchema<T>: Sized {
    /// Parse the schema into a config struct.
    ///
    /// If possible, the parser should try to continue parsing after
    /// encountering an error, pushing errors into `errors`. If the parser
    /// cannot continue parsing, it should return a [`ParsingStopped`] error.
    fn parse_schema(&self, errors: &mut ParseErrors<'_>) -> Result<T, ParsingStopped>;
}

/// Extension trait on schema types to parse them into config types.
///
/// This is useful over `ParseSchema<T>` so that you can use turbo-fish syntax
/// to specify the type to parse into.
pub(crate) trait ParseSchemaExt {
    /// Parse the schema into a config struct.
    fn parse<T>(&self, errors: &mut ParseErrors<'_>) -> Result<T, ParsingStopped>
    where
        Self: ParseSchema<T>;
}

impl<T> ParseSchemaExt for T {
    fn parse<U>(&self, errors: &mut ParseErrors<'_>) -> Result<U, ParsingStopped>
    where
        T: ParseSchema<U>,
    {
        self.parse_schema(errors)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::Vtl2SettingsErrorCode;
    use crate::Vtl2SettingsErrorInfo;
    use guid::Guid;
    use prost::Message;
    use test_with_tracing::test;

    fn sample_disk_params(device_id: &str, model_number: &str) -> crate::DiskParameters {
        crate::DiskParameters {
            device_id: device_id.into(),
            vendor_id: "Msft".into(),
            product_id: "Virtual Disk".into(),
            product_revision_level: "1.0".into(),
            serial_number: "some serial number".into(),
            model_number: model_number.into(),
            medium_rotation_rate: 0,
            physical_sector_size: None,
            fua: Some(false),
            write_cache: Some(true),
            scsi_disk_size_in_bytes: None,
            odx: None,
            unmap: None,
            max_transfer_length: None,
        }
    }

    fn sample_backing(sub_device_path: u32) -> crate::PhysicalDevices {
        crate::PhysicalDevices::Single {
            device: crate::PhysicalDevice {
                device_type: crate::DeviceType::NVMe,
                vmbus_instance_id: "3217a48a-c820-4727-8c4c-3e2086aba839".parse().unwrap(),
                sub_device_path,
            },
        }
    }

    fn assert_sample_settings(settings: &crate::Vtl2Settings, legacy: bool) {
        assert_eq!(settings.fixed.scsi_sub_channels, 31);
        assert_eq!(settings.fixed.io_ring_size, 256);
        assert_eq!(settings.fixed.max_bounce_buffer_pages, None);
        assert_eq!(
            settings.dynamic.ide_controller,
            Some(crate::IdeController {
                instance_id: "9e14fd10-19cb-4da5-b667-e8e38a436cb8".parse().unwrap(),
                disks: vec![crate::IdeDisk {
                    channel: 0,
                    location: 0,
                    disk_params: sample_disk_params(
                        "d32872fd-e6a6-474c-a1a6-dd0d5248857e",
                        "some model number",
                    ),
                    physical_devices: sample_backing(1),
                    ntfs_guid: None,
                    is_dvd: false,
                }],
                io_queue_depth: None,
            })
        );
        let mut scsi_controllers = vec![crate::ScsiController {
            instance_id: if legacy {
                "ca56751f-e643-4bef-bf54-f73678e8b7b5"
            } else {
                "ca567511-e643-4bef-bf54-f73678e8b7b5"
            }
            .parse()
            .unwrap(),
            disks: [
                ("8c3c18a5-fd30-4700-bea3-d1a643ea77d0", 0, 2),
                ("231dccec-d821-469c-afb7-622711249aaa", 1, 3),
            ]
            .map(|(id, location, path)| crate::ScsiDisk {
                location,
                disk_params: sample_disk_params(id, "some model number"),
                physical_devices: sample_backing(path),
                ntfs_guid: None,
                is_dvd: false,
            })
            .into(),
            io_queue_depth: None,
        }];
        if !legacy {
            scsi_controllers.push(crate::ScsiController {
                instance_id: "ca567512-e643-4bef-bf54-f73678e8b7b5".parse().unwrap(),
                disks: vec![crate::ScsiDisk {
                    location: 2,
                    disk_params: sample_disk_params(
                        "9A1714E8-4490-4D97-B4D8-E80888A7992E",
                        "some module number",
                    ),
                    physical_devices: crate::PhysicalDevices::Striped {
                        devices: [
                            "1B863315-B019-4F7B-AE4B-D1A4E60FC73E",
                            "0C6F3775-E810-4BD2-975A-FFE1413BBA89",
                            "F7B7ECC5-82B9-4FCB-BA61-9D2ADD490FD4",
                            "5ED341EE-D76C-483D-AB90-3FA84FD8555B",
                            "96FD55DC-9922-4618-AC35-A29639A19887",
                            "280FE622-D2D6-433B-A7E1-9DE878640324",
                        ]
                        .map(|id| crate::PhysicalDevice {
                            device_type: crate::DeviceType::NVMe,
                            vmbus_instance_id: id.parse().unwrap(),
                            sub_device_path: 1,
                        })
                        .into(),
                        chunk_size_in_kb: 128,
                    },
                    ntfs_guid: None,
                    is_dvd: false,
                }],
                io_queue_depth: None,
            });
        }
        assert_eq!(settings.dynamic.scsi_controllers, scsi_controllers);
        assert!(settings.dynamic.nvme_controllers.is_empty());
        assert_eq!(
            nic_snapshot(settings),
            [(
                "9e14fd10-19cb-4da5-b667-e8e38a436cb8".parse().unwrap(),
                None,
                None,
            )]
        );
    }

    fn nic_snapshot(settings: &crate::Vtl2Settings) -> Vec<(Guid, Option<Guid>, Option<u16>)> {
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

    // Test: Decode the minimal version-only JSON configuration.
    // Expected: Documented queue defaults apply and no devices are invented.
    #[test]
    fn minimal_sample_uses_queue_defaults_without_devices() {
        // { "version": "V1" }
        let json = b"{ \"version\": \"V1\" }";
        let settings = crate::Vtl2Settings::read_from(json, Default::default()).unwrap();
        assert_eq!(settings.fixed.scsi_sub_channels, 0);
        assert_eq!(settings.fixed.io_ring_size, 256);
        assert_eq!(settings.fixed.max_bounce_buffer_pages, None);
        assert!(settings.dynamic.ide_controller.is_none());
        assert!(settings.dynamic.scsi_controllers.is_empty());
        assert!(settings.dynamic.nvme_controllers.is_empty());
        assert!(settings.dynamic.nic_devices.is_empty());
    }

    // Test: Decode the namespaced sample with single and striped physical backing.
    // Expected: Every disk identity, option and ordered backing reaches its controller.
    #[test]
    fn namespace_sample_preserves_complete_storage_configuration() {
        let json = include_bytes!("vtl2s_test_namespace.json");
        let settings = crate::Vtl2Settings::read_from(json, Default::default()).unwrap();
        assert_sample_settings(&settings, false);
    }

    // Test: Encode the sample's outer envelope as protobuf, retaining nested JSON bytes.
    // Expected: The inner bytes remain exact and the complete configuration is preserved.
    #[test]
    fn protobuf_envelope_preserves_nested_json_and_storage_configuration() {
        let json = include_bytes!("vtl2s_test_namespace.json");
        let settings: Vtl2Settings = crate::Vtl2Settings::read(json).unwrap();
        // read only decode the top level payload, namespace settings chunk keeps its encoding
        let base_json: &[u8] = &settings.namespace_settings[0].settings;
        assert_eq!(base_json, include_bytes!("vtl2s_test_json.json"));
        let mut buf = Vec::new();
        settings.encode(&mut buf).unwrap();
        let settings = crate::Vtl2Settings::read_from(&buf, Default::default()).unwrap();
        assert_sample_settings(&settings, false);
    }

    // Test: Decode legacy disk declarations including string-valued sub-device paths.
    // Expected: Legacy aliases preserve all disk options and the correct backing identities.
    #[test]
    fn legacy_sample_preserves_complete_storage_configuration() {
        let settings = crate::Vtl2Settings::read_from(
            include_bytes!("vtl2s_test_compat.json"),
            Default::default(),
        )
        .unwrap();
        assert_sample_settings(&settings, true);
    }

    // Test: Decode exactly four SCSI controllers, including a VScsi-backed disk.
    // Expected: All four distinct identities survive, including the disk's backing type.
    #[test]
    fn validation_test_max_storage_controllers() {
        let settings = crate::Vtl2Settings::read_from(
            include_bytes!("vtl2s_test_max_storage_controllers.json"),
            Default::default(),
        )
        .unwrap();
        assert_eq!(settings.fixed.scsi_sub_channels, 1);
        assert!(settings.dynamic.ide_controller.is_none());
        assert!(settings.dynamic.nvme_controllers.is_empty());
        assert!(settings.dynamic.nic_devices.is_empty());
        let controllers = &settings.dynamic.scsi_controllers;
        assert_eq!(controllers.len(), 4);
        for (controller, id) in controllers.iter().zip([
            "0bf355d1-0cae-411e-9662-86c3035556ae",
            "0bf355d2-0cae-411e-9662-86c3035556ae",
            "0bf355d3-0cae-411e-9662-86c3035556ae",
            "0bf355d4-0cae-411e-9662-86c3035556ae",
        ]) {
            assert_eq!(controller.instance_id, id.parse().unwrap());
            assert_eq!(controller.io_queue_depth, None);
        }
        assert!(controllers[1..].iter().all(|c| c.disks.is_empty()));
        let [disk] = controllers[0].disks.as_slice() else {
            panic!("expected one disk on the first controller");
        };
        assert_eq!(disk.location, 0);
        assert_eq!(
            disk.disk_params,
            crate::DiskParameters {
                vendor_id: "SCSI".into(),
                product_id: "SCSI Disk".into(),
                serial_number: "2".into(),
                ..sample_disk_params("9fb1f839-b879-423a-93fe-43691514125c", "3")
            }
        );
        assert_eq!(disk.ntfs_guid, None);
        assert!(!disk.is_dvd);
        assert_eq!(
            disk.physical_devices,
            crate::PhysicalDevices::Single {
                device: crate::PhysicalDevice {
                    device_type: crate::DeviceType::VScsi,
                    vmbus_instance_id: "0E1F3333-9C52-45E1-8B45-7C7A69A25786".parse().unwrap(),
                    sub_device_path: 0,
                },
            }
        );
    }

    fn stable_error_json(err: &Vtl2SettingsErrorInfo) -> String {
        let mut value = serde_json::to_value(err).unwrap();
        let obj = value.as_object_mut().unwrap();
        obj.remove("file_name").unwrap();
        obj.remove("line").unwrap();
        serde_json::to_string(&value).unwrap()
    }

    // Test: Decode one SCSI controller beyond the four-controller boundary.
    // Expected: Exactly one stable error identifies the excess controller.
    #[test]
    fn validation_test_storage_controllers_exceeds_limits() {
        let err = crate::Vtl2Settings::read_from(
            include_bytes!("vtl2s_test_storage_controllers_exceeds_limits.json"),
            Default::default(),
        )
        .unwrap_err();

        let ParseError::Validation(err) = err else {
            panic!("wrong error {err:?}")
        };
        let [err] = err.errors.try_into().unwrap();
        assert_eq!(
            err.code(),
            Vtl2SettingsErrorCode::StorageScsiControllerExceedsMaxLimits
        );
        let expected = r#"{"error_id":"Configuration.StorageScsiControllerExceedsMaxLimits","message":"exceeded 4 max SCSI controllers, instance ID: 0bf355d5-0cae-411e-9662-86c3035556ae"}"#;
        assert_eq!(stable_error_json(&err).as_str(), expected);
    }

    // Test: Decode device and acceleration namespaces with paired and zero GUIDs.
    // Expected: Each of the three NIC identities retains its requested pairing.
    #[test]
    fn namespace_test_nic_namespaces() {
        /*
        NetworkDevice
        {
            "nic_devices": [
                {
                    "instance_id": "9e14fd10-19cb-4da5-b667-e8e38a436cb8"
                },
                {
                    "instance_id": "9e14fd11-19cb-4da5-b667-e8e38a436cb8"
                },
                {
                    "instance_id": "9e14fd12-19cb-4da5-b667-e8e38a436cb8"
                },
            ]
        }
        NetworkAcceleration
        {
            "nic_acceleration": [
                {
                    "instance_id": "9e14fd11-19cb-4da5-b667-e8e38a436cb8",
                    "subordinate_instance_id": "12345678-19cb-4da5-b667-e8e38a436cb8"
                },
                {
                    "instance_id": "9e14fd12-19cb-4da5-b667-e8e38a436cb8",
                    "subordinate_instance_id": "00000000-0000-0000-0000-000000000000"
                }
            ]
        }
        */

        let settings = crate::Vtl2Settings::read_from(
            include_bytes!("vtl2s_test_nic_namespaces.json"),
            Default::default(),
        )
        .unwrap();

        assert_eq!(3, settings.dynamic.nic_devices.len());

        let nic0 = settings
            .dynamic
            .nic_devices
            .iter()
            .find(|nic| {
                nic.instance_id
                    == "9e14fd10-19cb-4da5-b667-e8e38a436cb8"
                        .parse::<Guid>()
                        .unwrap()
            })
            .unwrap();
        assert_eq!(true, nic0.subordinate_instance_id.is_none());

        let nic1 = settings
            .dynamic
            .nic_devices
            .iter()
            .find(|nic| {
                nic.instance_id
                    == "9e14fd11-19cb-4da5-b667-e8e38a436cb8"
                        .parse::<Guid>()
                        .unwrap()
            })
            .unwrap();
        assert_eq!(
            "12345678-19cb-4da5-b667-e8e38a436cb8"
                .parse::<Guid>()
                .unwrap(),
            nic1.subordinate_instance_id.unwrap()
        );

        let nic2 = settings
            .dynamic
            .nic_devices
            .iter()
            .find(|nic| {
                nic.instance_id
                    == "9e14fd12-19cb-4da5-b667-e8e38a436cb8"
                        .parse::<Guid>()
                        .unwrap()
            })
            .unwrap();
        assert_eq!(true, nic2.subordinate_instance_id.is_none());
    }

    // Test: Apply a base update with no network information to populated settings.
    // Expected: Existing NIC identities and pairings remain unchanged.
    #[test]
    fn namespace_test_empty_nic_devices_ignored_json() {
        let old_settings = crate::Vtl2Settings::read_from(
            include_bytes!("vtl2s_test_nic_namespaces.json"),
            Default::default(),
        )
        .unwrap();
        assert_eq!(3, old_settings.dynamic.nic_devices.len());

        let no_nic_settings = crate::Vtl2Settings::read_from(
            include_bytes!("vtl2s_test_json_no_nic.json"),
            Default::default(),
        )
        .unwrap();
        assert_eq!(0, no_nic_settings.dynamic.nic_devices.len());

        let settings = crate::Vtl2Settings::read_from(
            include_bytes!("vtl2s_test_json_no_nic.json"),
            old_settings.clone(),
        )
        .unwrap();
        assert_eq!(3, settings.dynamic.nic_devices.len());
        assert_eq!(nic_snapshot(&settings), nic_snapshot(&old_settings));
    }

    // Test: Apply the device and acceleration JSON namespaces to an empty network.
    // Expected: The new NICs and their pairings match the decoded update.
    #[test]
    fn namespace_test_adding_nic_devices_json() {
        let old_settings = crate::Vtl2Settings::read_from(
            include_bytes!("vtl2s_test_json_no_nic.json"),
            Default::default(),
        )
        .unwrap();
        assert_eq!(0, old_settings.dynamic.nic_devices.len());

        let nic_settings = crate::Vtl2Settings::read_from(
            include_bytes!("vtl2s_test_nic_namespaces.json"),
            Default::default(),
        )
        .unwrap();
        assert_eq!(3, nic_settings.dynamic.nic_devices.len());

        let settings = crate::Vtl2Settings::read_from(
            include_bytes!("vtl2s_test_nic_namespaces.json"),
            old_settings.clone(),
        )
        .unwrap();
        assert_eq!(3, settings.dynamic.nic_devices.len());
        assert_eq!(nic_snapshot(&settings), nic_snapshot(&nic_settings));
    }

    // Test: Encode the outer network envelope as protobuf while retaining inner JSON.
    // Expected: All NIC identities and pairings survive the mixed encoding.
    #[test]
    fn namespace_test_adding_nic_devices_protobuf() {
        let json = include_bytes!("vtl2s_test_nic_namespaces.json");
        let settings: Vtl2Settings = crate::Vtl2Settings::read(json).unwrap();
        assert_eq!("NetworkDevice", settings.namespace_settings[0].namespace);
        let mut buf = Vec::new();
        settings.encode(&mut buf).unwrap();
        let settings = crate::Vtl2Settings::read_from(&buf, Default::default()).unwrap();
        assert_eq!(3, settings.dynamic.nic_devices.len());
        let expected = crate::Vtl2Settings::read_from(json, Default::default()).unwrap();
        assert_eq!(nic_snapshot(&settings), nic_snapshot(&expected));
    }

    // Test: Send an explicit empty protobuf NetworkDevice update to populated settings.
    // Expected: All old NICs are removed while the fixed configuration is preserved.
    #[test]
    fn namespace_test_empty_nic_devices_protobuf() {
        let old_settings = crate::Vtl2Settings::read_from(
            include_bytes!("vtl2s_test_nic_namespaces.json"),
            Default::default(),
        )
        .unwrap();
        assert_eq!(3, old_settings.dynamic.nic_devices.len());

        // Create protobuff of empty nic_devices[]
        let json = include_bytes!("vtl2s_test_json_no_nic.json");
        let empty_json_settings: Vtl2Settings = crate::Vtl2Settings::read(json).unwrap();
        let mut empty_protobuf = Vec::new();
        empty_json_settings.encode(&mut empty_protobuf).unwrap();

        // Create Vtl2Settings with NetworkDevices and no nic_devices
        let mut empty_vtl2_settings: Vtl2Settings =
            crate::Vtl2Settings::read(include_bytes!("vtl2s_test_nic_namespaces.json")).unwrap();
        empty_vtl2_settings.namespace_settings.pop(); // Get rid of NetworkAcceleration
        empty_vtl2_settings.namespace_settings[0].settings = empty_protobuf; // Empty nic_devices[]

        let mut buf = Vec::new();
        empty_vtl2_settings.encode(&mut buf).unwrap();
        let old_fixed = old_settings.fixed.clone();
        let settings = crate::Vtl2Settings::read_from(&buf, old_settings).unwrap();
        assert_eq!(0, settings.dynamic.nic_devices.len());
        assert_eq!(
            settings.fixed.scsi_sub_channels,
            old_fixed.scsi_sub_channels
        );
        assert_eq!(settings.fixed.io_ring_size, old_fixed.io_ring_size);
        assert_eq!(
            settings.fixed.max_bounce_buffer_pages,
            old_fixed.max_bounce_buffer_pages
        );
    }
}
