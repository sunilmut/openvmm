// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource definitions for PCI devices.

#![forbid(unsafe_code)]

use chipset_device::mmio::RegisterMmioIntercept;
use chipset_device_resources::ErasedChipsetDevice;
use chipset_device_resources::ResolvedChipsetDevice;
use guestmem::DoorbellRegistration;
use guestmem::MemoryMapper;
use pci_core::dma::DmaTarget;
use std::sync::Arc;
use vm_resource::CanResolveTo;
use vm_resource::kind::PciDeviceHandleKind;
use vmcore::vm_task::VmTaskDriverSource;

impl CanResolveTo<ResolvedPciDevice> for PciDeviceHandleKind {
    type Input<'a> = ResolvePciDeviceHandleParams<'a>;
}

/// A resolved PCI device.
pub struct ResolvedPciDevice(pub ErasedChipsetDevice, bool);

impl ResolvedPciDevice {
    /// Opts this endpoint into removal without a guest acknowledgment.
    pub fn with_forced_removal(mut self) -> Self {
        self.1 = true;
        self
    }

    /// Whether this endpoint can be removed without a guest acknowledgment.
    pub fn supports_forced_removal(&self) -> bool {
        self.1
    }
}

impl<T: Into<ResolvedChipsetDevice>> From<T> for ResolvedPciDevice {
    fn from(value: T) -> Self {
        Self(value.into().0, false)
    }
}

/// Parameters used when resolving a resource with kind [`PciDeviceHandleKind`].
pub struct ResolvePciDeviceHandleParams<'a> {
    /// DMA and MSI target for the device.
    pub dma_target: &'a DmaTarget,
    /// An object with which to register MMIO regions.
    pub register_mmio: &'a mut (dyn RegisterMmioIntercept + Send),
    /// The VM's task driver source.
    pub driver_source: &'a VmTaskDriverSource,
    /// An object with which to register doorbell regions.
    pub doorbell_registration: Option<Arc<dyn DoorbellRegistration>>,
    /// An object with which to register shared memory regions.
    pub shared_mem_mapper: Option<&'a dyn MemoryMapper>,
    /// Host hardware that can back this device, if the device is attached
    /// to a VPCI bus on a platform that supports it.
    pub vpci_hardware: Option<&'a dyn VpciHardwareBacking>,
}

/// Host hardware that can back a VPCI device whose configuration space is
/// emulated in user mode, such as a FlexIOV device emulator running in
/// hardware mode.
pub trait VpciHardwareBacking: Send + Sync {
    /// Allocates hardware from the host provider (the physical function
    /// driver that registered the `provider` interface), passing it the
    /// provider-specific `config`.
    fn allocate(
        &self,
        provider: guid::Guid,
        config: &[u8],
    ) -> anyhow::Result<Box<dyn VpciHardwareAllocation>>;
}

/// The host hardware allocated for a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpciHardwareInfo {
    /// The LUID of the physical function.
    pub physical_function_id: u64,
    /// The LUID of the virtual function.
    pub virtual_function_id: u64,
    /// The index of the virtual function.
    pub virtual_function_index: u16,
    /// The path to open the physical function's device interface.
    pub physical_function_path: String,
}

/// Hardware allocated by [`VpciHardwareBacking::allocate`].
pub trait VpciHardwareAllocation: Send {
    /// Returns the allocated hardware.
    fn info(&self) -> &VpciHardwareInfo;

    /// Creates the hypervisor device for the hardware. `probed_bars` are the
    /// BAR values, as probed with all ones, that the device exposes to the
    /// guest.
    ///
    /// The device's interrupts are delivered and remapped through the
    /// hypervisor device, which the VPCI bus uses as its interrupt mapper.
    fn create_device(
        self: Box<Self>,
        probed_bars: &[u32; 6],
    ) -> anyhow::Result<Box<dyn VpciHardwareDevice>>;
}

/// A hypervisor device backed by host hardware.
///
/// The device is powered down and removed when dropped.
pub trait VpciHardwareDevice: Send {
    /// Powers on the device if needed and maps the BAR ranges that the
    /// hardware provider allows to be accessed directly. `bars` contains the
    /// guest physical base address of each BAR that the guest has assigned.
    fn enable_mmio(&mut self, bars: &[(u8, u64)]) -> anyhow::Result<()>;

    /// Unmaps the BAR ranges mapped by [`Self::enable_mmio`].
    fn disable_mmio(&mut self);

    /// Reads from a directly accessible BAR range. Returns `false` if the
    /// range is not directly accessible and must be emulated.
    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]) -> bool;

    /// Writes to a directly accessible BAR range. Returns `false` if the
    /// range is not directly accessible and must be emulated.
    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8]) -> bool;
}
