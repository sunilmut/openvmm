// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource definitions for PCI devices emulated by Hyper-V FlexIOV user mode
//! emulators (UMEDs).

#![forbid(unsafe_code)]

use guid::Guid;
use mesh::MeshPayload;
use vm_resource::ResourceId;
use vm_resource::kind::PciDeviceHandleKind;

/// A handle to a PCI device emulated by a FlexIOV UMED.
#[derive(MeshPayload)]
pub struct FlexIovUmedHandle {
    /// Path to the UMED DLL.
    pub dll_path: String,
    /// The COM class ID of the UMED's `IFiovDevice` implementation.
    pub clsid: Guid,
    /// The UMED-specific configuration strings passed to
    /// `IFiovDevice::SetConfiguration`.
    pub configuration: Vec<String>,
    /// The device instance ID reported to the UMED.
    pub instance_id: Guid,
    /// The VM name reported to the UMED.
    pub vm_name: String,
    /// The VM ID reported to the UMED.
    pub vm_id: Guid,
    /// The processor count reported to the UMED.
    pub processor_count: u32,
    /// Whether the device is assigned to VTL2 (the paravisor) rather than
    /// VTL0, as reported to the UMED.
    pub assigned_to_hcl: bool,
}

impl ResourceId<PciDeviceHandleKind> for FlexIovUmedHandle {
    const ID: &'static str = "flexiov_umed";
}
