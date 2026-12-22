// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Deserialization DTOs for the public Windows HCS `ComputeSystem` JSON schema
//! (`SchemaVersion 2.x`).
//!
//! Only the subset of HCS fields consumed by `openvmm_hyperv_adapter` is modeled
//! here; unknown or VMMS-internal fields (such as `Owner`, `DisplayName`,
//! `Keyboard`, `Mouse`, `VideoMonitor`, `VMBus`, or future schema additions)
//! are ignored for forward compatibility across Windows releases.

use anyhow::Context as _;
use anyhow::bail;
use serde::Deserialize;
use std::collections::BTreeMap;

/// Maximum accepted HCS JSON payload size (4 MiB).
pub const MAX_HCS_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Top-level Windows HCS `ComputeSystem` JSON document.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsComputeSystem {
    /// HCS schema version (`Major == 2`).
    pub schema_version: Option<HcsSchemaVersion>,
    /// Virtual machine configuration payload.
    pub virtual_machine: Option<HcsVirtualMachine>,
}

/// HCS `SchemaVersion` (`Major.Minor`).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsSchemaVersion {
    pub major: u32,
    pub minor: u32,
}

/// HCS `VirtualMachine` configuration object.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsVirtualMachine {
    /// When `true`, guest reset halts the VM instead of rebooting.
    pub stop_on_reset: bool,
    /// Processor and memory topology.
    pub compute_topology: Option<HcsComputeTopology>,
    /// Chipset, firmware/UEFI, and SMBIOS identity settings.
    pub chipset: Option<HcsChipset>,
    /// Virtual devices (SCSI, COM ports, synthetic network adapters, etc.).
    pub devices: Option<HcsDevices>,
}

/// HCS `ComputeTopology`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsComputeTopology {
    pub memory: Option<HcsMemory>,
    pub processor: Option<HcsProcessor>,
}

/// HCS `ComputeTopology.Memory`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsMemory {
    #[serde(rename = "SizeInMB")]
    pub size_in_mb: Option<u64>,
    #[serde(rename = "LowMmioGapInMB")]
    pub low_mmio_gap_in_mb: Option<u64>,
    #[serde(rename = "HighMmioBaseInMB")]
    pub high_mmio_base_in_mb: Option<u64>,
    #[serde(rename = "HighMmioGapInMB")]
    pub high_mmio_gap_in_mb: Option<u64>,
}

/// HCS `ComputeTopology.Processor`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsProcessor {
    pub count: Option<u32>,
}

/// HCS `VirtualMachine.Chipset`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsChipset {
    pub uefi: Option<HcsUefi>,
    pub system_information: Option<HcsUefiSystemInformation>,
    pub bios_serial_number: Option<String>,
    #[serde(rename = "BiosGUID")]
    pub bios_guid: Option<String>,
}

/// HCS `Chipset.Uefi`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsUefi {
    /// Presence of a non-zero Secure Boot template GUID enables UEFI Secure
    /// Boot with the corresponding initial variable set.
    pub secure_boot_template_id: Option<String>,
}

/// HCS `Chipset.SystemInformation` (SMBIOS Type 1 identity overrides).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsUefiSystemInformation {
    #[serde(rename = "UUID")]
    pub uuid: Option<String>,
    pub serial_number: Option<String>,
    pub family: Option<String>,
    pub manufacturer: Option<String>,
    pub product_name: Option<String>,
    #[serde(rename = "SKUNumber")]
    pub sku_number: Option<String>,
    pub version: Option<String>,
}

/// HCS `VirtualMachine.Devices`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsDevices {
    /// Map of SCSI controller key (index string or controller GUID) to controller config.
    pub scsi: BTreeMap<String, HcsScsiController>,
    /// Map of COM port index string (`"0"`, `"1"`, ...) to COM port config.
    pub com_ports: BTreeMap<String, HcsComPort>,
    /// Map of adapter key (friendly name or GUID) to synthetic NIC config.
    pub network_adapters: BTreeMap<String, HcsNetworkAdapter>,
}

/// HCS `Devices.Scsi[controller]`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsScsiController {
    /// Map of LUN number string (`"0"`, `"1"`, ...) to disk attachment.
    pub attachments: BTreeMap<String, HcsScsiAttachment>,
}

/// HCS `Devices.Scsi[controller].Attachments[lun]`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsScsiAttachment {
    #[serde(rename = "Type")]
    pub attachment_type: Option<String>,
    pub path: Option<String>,
    pub read_only: bool,
}

/// HCS `Devices.ComPorts[port]`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsComPort {
    pub named_pipe: Option<String>,
}

/// HCS `Devices.NetworkAdapters[name]`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsNetworkAdapter {
    pub instance_id: Option<String>,
    pub mac_address: Option<String>,
    pub switch_id: Option<String>,
    pub port_id: Option<String>,
    /// When omitted (standard HCS callers), defaults to connected.
    pub is_connected: Option<bool>,
}

/// Parses and validates a UTF-8 Windows HCS `ComputeSystem` JSON payload.
pub fn parse_hcs_compute_system(json_bytes: &[u8]) -> anyhow::Result<HcsComputeSystem> {
    if json_bytes.is_empty() {
        bail!("vm_config_json must not be empty");
    }
    if json_bytes.len() > MAX_HCS_JSON_BYTES {
        bail!(
            "vm_config_json size ({} bytes) exceeds maximum allowed ({MAX_HCS_JSON_BYTES} bytes)",
            json_bytes.len()
        );
    }
    // Strip optional UTF-8 BOM defensively.
    let trimmed = json_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(json_bytes);
    let doc: HcsComputeSystem =
        serde_json::from_slice(trimmed).context("failed to parse HCS ComputeSystem JSON")?;

    if let Some(version) = &doc.schema_version {
        if version.major != 2 {
            bail!(
                "unsupported HCS SchemaVersion {}.{} (expected major version 2)",
                version.major,
                version.minor
            );
        }
    }
    if doc.virtual_machine.is_none() {
        bail!("HCS ComputeSystem JSON is missing required 'VirtualMachine' object");
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_vmms_style_hcs_json_and_ignores_unknown_fields() {
        let json = br#"{
            "Owner": "VMMS",
            "SchemaVersion": { "Major": 2, "Minor": 5 },
            "VirtualMachine": {
                "StopOnReset": true,
                "DisplayName": "GuestBvtWin",
                "ComputeTopology": {
                    "Memory": { "SizeInMB": 2048, "LowMmioGapInMB": 1024 },
                    "Processor": { "Count": 2, "ExposeVirtualizationExtensions": false }
                },
                "Chipset": {
                    "Uefi": {
                        "SecureBootTemplateId": "1734c6e8-3154-4dda-ba5f-a874cc483422",
                        "Console": "ComPort1"
                    },
                    "SystemInformation": {
                        "Manufacturer": "Microsoft Corporation",
                        "ProductName": "Virtual Machine",
                        "UUID": "e94c55c6-4154-4177-9d40-9c0c024fba4f"
                    }
                },
                "Devices": {
                    "VideoMonitor": { "HorizontalResolution": 1024, "VerticalResolution": 768 },
                    "ComPorts": {
                        "0": { "NamedPipe": "\\\\.\\pipe\\GuestBvtWin-com1" }
                    },
                    "Scsi": {
                        "0": {
                            "Attachments": {
                                "0": { "Type": "VirtualDisk", "Path": "C:\\TestVM\\GuestBvtWin.vhdx" },
                                "1": { "Type": "VirtualDisk", "Path": "C:\\TestVM\\data.vhd", "ReadOnly": true }
                            }
                        }
                    },
                    "NetworkAdapters": {
                        "56074c8d-9524-450b-af92-88bc151de29b": {
                            "InstanceId": "56074c8d-9524-450b-af92-88bc151de29b",
                            "MacAddress": "00-15-5D-C8-AF-02",
                            "SwitchId": "def182b5-07a4-40d1-945b-9cf05745f39c",
                            "PortId": "f604bcb3-6204-45dd-994a-b4d372800b66",
                            "IsConnected": true
                        }
                    }
                }
            }
        }"#;

        let doc = parse_hcs_compute_system(json).expect("valid HCS JSON");
        let vm = doc.virtual_machine.expect("VirtualMachine");
        assert!(vm.stop_on_reset);
        let topo = vm.compute_topology.expect("ComputeTopology");
        assert_eq!(topo.memory.expect("Memory").size_in_mb, Some(2048));
        assert_eq!(topo.processor.expect("Processor").count, Some(2));
        let devices = vm.devices.expect("Devices");
        assert_eq!(devices.scsi["0"].attachments.len(), 2);
        assert!(devices.scsi["0"].attachments["1"].read_only);
        assert_eq!(devices.network_adapters.len(), 1);
    }

    #[test]
    fn rejects_empty_missing_vm_and_unsupported_schema_major() {
        assert!(parse_hcs_compute_system(b"").is_err());
        assert!(parse_hcs_compute_system(br#"{"SchemaVersion":{"Major":2,"Minor":0}}"#).is_err());
        assert!(
            parse_hcs_compute_system(
                br#"{"SchemaVersion":{"Major":1,"Minor":0},"VirtualMachine":{}}"#
            )
            .is_err()
        );
    }
}
