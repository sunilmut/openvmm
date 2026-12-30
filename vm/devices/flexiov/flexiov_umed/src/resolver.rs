// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource resolver for FlexIOV UMED PCI devices.

use crate::VmInformation;
use crate::pci::FlexIovPciDevice;
use crate::pci::FlexIovPciDeviceConfig;
use crate::pci::NewDeviceError;
use flexiov_resources::FlexIovUmedHandle;
use pci_resources::ResolvePciDeviceHandleParams;
use pci_resources::ResolvedPciDevice;
use vm_resource::ResolveResource;
use vm_resource::declare_static_resolver;
use vm_resource::kind::PciDeviceHandleKind;

/// Resource resolver for [`FlexIovUmedHandle`].
pub struct FlexIovUmedResolver;

declare_static_resolver! {
    FlexIovUmedResolver,
    (PciDeviceHandleKind, FlexIovUmedHandle),
}

impl ResolveResource<PciDeviceHandleKind, FlexIovUmedHandle> for FlexIovUmedResolver {
    type Output = ResolvedPciDevice;
    type Error = NewDeviceError;

    fn resolve(
        &self,
        resource: FlexIovUmedHandle,
        input: ResolvePciDeviceHandleParams<'_>,
    ) -> Result<Self::Output, Self::Error> {
        let FlexIovUmedHandle {
            dll_path,
            clsid,
            configuration,
            instance_id,
            vm_name,
            vm_id,
            processor_count,
        } = resource;
        let device = FlexIovPciDevice::new(
            FlexIovPciDeviceConfig {
                dll_path: dll_path.as_ref(),
                clsid,
                configuration: &configuration,
                vm_info: VmInformation {
                    name: vm_name,
                    vm_id,
                    processor_count,
                    device_instance_id: instance_id,
                    assigned_to_hcl: false,
                    restricted_memory_access: true,
                    vm_version: None,
                },
            },
            input.dma_target,
            input.register_mmio,
        )?;
        Ok(device.into())
    }
}
