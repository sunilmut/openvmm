// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource resolver for FlexIOV UMED PCI devices.

use crate::VmInformation;
use crate::pci::FlexIovPciDevice;
use crate::pci::FlexIovPciDeviceConfig;
use crate::pci::NewDeviceError;
use async_trait::async_trait;
use flexiov_resources::FlexIovUmedHandle;
use pci_resources::ResolvePciDeviceHandleParams;
use pci_resources::ResolvedPciDevice;
use power_resources::PowerRequestHandleKind;
use thiserror::Error;
use vm_resource::AsyncResolveResource;
use vm_resource::IntoResource;
use vm_resource::PlatformResource;
use vm_resource::ResolveError;
use vm_resource::ResourceResolver;
use vm_resource::declare_static_async_resolver;
use vm_resource::kind::PciDeviceHandleKind;

/// Resource resolver for [`FlexIovUmedHandle`].
pub struct FlexIovUmedResolver;

declare_static_async_resolver! {
    FlexIovUmedResolver,
    (PciDeviceHandleKind, FlexIovUmedHandle),
}

/// An error resolving a [`FlexIovUmedHandle`].
#[derive(Debug, Error)]
pub enum ResolveFlexIovError {
    /// The VM power request client could not be resolved.
    #[error("failed to resolve power request")]
    PowerRequest(#[source] ResolveError),
    /// The device could not be created.
    #[error(transparent)]
    Device(#[from] NewDeviceError),
}

#[async_trait]
impl AsyncResolveResource<PciDeviceHandleKind, FlexIovUmedHandle> for FlexIovUmedResolver {
    type Output = ResolvedPciDevice;
    type Error = ResolveFlexIovError;

    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        resource: FlexIovUmedHandle,
        input: ResolvePciDeviceHandleParams<'_>,
    ) -> Result<Self::Output, Self::Error> {
        let power_request = resolver
            .resolve::<PowerRequestHandleKind, _>(PlatformResource.into_resource(), ())
            .await
            .map_err(ResolveFlexIovError::PowerRequest)?;
        let FlexIovUmedHandle {
            dll_path,
            clsid,
            configuration,
            instance_id,
            vm_name,
            vm_id,
            processor_count,
            assigned_to_hcl,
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
                    assigned_to_hcl,
                    // Hyper-V restricts guest memory access for hierarchical
                    // and isolated VMs, which OpenVMM does not host UMEDs in.
                    // Restrict it here only if apertures cannot be created;
                    // hardware-backed UMEDs are restricted later.
                    restricted_memory_access: input
                        .dma_target
                        .guest_memory()
                        .full_mapping()
                        .is_none(),
                    vm_version: None,
                },
                power_request,
                vpci_hardware: input.vpci_hardware,
            },
            input.dma_target,
            input.register_mmio,
        )?;
        Ok(device.into())
    }
}
