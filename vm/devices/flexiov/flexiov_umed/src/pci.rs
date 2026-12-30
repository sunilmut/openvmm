// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A PCI device backed by a FlexIOV UMED.
//!
//! The standard type 0 header (identity, BARs, command register, interrupt
//! line) is emulated locally so that BAR decoding works with OpenVMM's MMIO
//! intercepts. The status register, capabilities pointer, and everything
//! from offset 0x40 up (including the UMED's MSI-X and PCIe capabilities) are
//! forwarded to the UMED. BAR accesses are forwarded to the UMED by BAR
//! index and offset.

use crate::BAR_COUNT;
use crate::BarSelector;
use crate::CriticalErrorKind;
use crate::FiovPlatform;
use crate::UmedDevice;
use crate::UmedError;
use crate::VmInformation;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::mmio::MmioIntercept;
use chipset_device::mmio::RegisterMmioIntercept;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigSpace;
use guestmem::GuestMemory;
use inspect::InspectMut;
use pci_core::cfg_space_emu::BarMemoryKind;
use pci_core::cfg_space_emu::ConfigSpaceType0Emulator;
use pci_core::cfg_space_emu::DeviceBars;
use pci_core::cfg_space_emu::Prefetchability;
use pci_core::dma::DmaTarget;
use pci_core::msi::MsiTarget;
use pci_core::spec::hwid::ClassCode;
use pci_core::spec::hwid::HardwareIds;
use pci_core::spec::hwid::ProgrammingInterface;
use pci_core::spec::hwid::Subclass;
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;
use vmcore::device_state::ChangeDeviceState;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;
use vmcore::save_restore::SavedStateNotSupported;

const COMMAND_STATUS: u16 = 0x04;
const CAPABILITIES_PTR: u16 = 0x34;
const HEADER_END: u16 = 0x40;

/// Parameters for creating a [`FlexIovPciDevice`].
pub struct FlexIovPciDeviceConfig<'a> {
    /// Path to the UMED DLL.
    pub dll_path: &'a Path,
    /// The UMED's COM class ID.
    pub clsid: guid::Guid,
    /// UMED configuration strings.
    pub configuration: &'a [String],
    /// VM metadata reported to the UMED.
    pub vm_info: VmInformation,
}

/// An error creating a [`FlexIovPciDevice`].
#[derive(Debug, Error)]
pub enum NewDeviceError {
    /// A UMED call failed.
    #[error(transparent)]
    Umed(#[from] UmedError),
    /// The UMED reported a BAR layout that is not supported.
    #[error("unsupported BAR {index} layout {probed:#x}")]
    UnsupportedBar {
        /// The BAR index.
        index: usize,
        /// The probed BAR value.
        probed: u32,
    },
}

/// A PCI device emulated by a FlexIOV UMED.
#[derive(InspectMut)]
pub struct FlexIovPciDevice {
    cfg_space: ConfigSpaceType0Emulator,
    #[inspect(skip)]
    umed: UmedDevice,
    running: bool,
}

struct Platform {
    guest_memory: GuestMemory,
    msi: MsiTarget,
}

impl FiovPlatform for Platform {
    fn read_guest_memory(&self, gpa: u64, data: &mut [u8]) -> anyhow::Result<()> {
        Ok(self.guest_memory.read_at(gpa, data)?)
    }

    fn write_guest_memory(&self, gpa: u64, data: &[u8]) -> anyhow::Result<()> {
        Ok(self.guest_memory.write_at(gpa, data)?)
    }

    fn deliver_msi(&self, address: u64, data: u32) {
        self.msi.signal_msi(address, data);
    }

    fn signal_critical_error(&self, kind: CriticalErrorKind) {
        tracelimit::error_ratelimited!(?kind, "UMED critical error");
    }

    fn clear_critical_error(&self, kind: CriticalErrorKind) {
        tracelimit::info_ratelimited!(?kind, "UMED critical error cleared");
    }

    fn initiate_machine_check(&self, reason: &str) {
        tracelimit::error_ratelimited!(reason, "UMED requested a machine check");
    }
}

fn bar_len(mask: u64) -> u64 {
    (!mask).wrapping_add(1)
}

/// Builds the BAR layout from the UMED's probed BAR values.
fn device_bars(
    probed: &[u32; BAR_COUNT],
    register_mmio: &mut dyn RegisterMmioIntercept,
) -> Result<DeviceBars, NewDeviceError> {
    let mut bars = DeviceBars::new();
    let mut index = 0;
    while index < BAR_COUNT {
        let value = probed[index];
        if value == 0 {
            index += 1;
            continue;
        }
        let unsupported = NewDeviceError::UnsupportedBar {
            index,
            probed: value,
        };
        // I/O BARs are not supported.
        if value & 1 != 0 {
            return Err(unsupported);
        }
        let bar = index as u8;
        let name = format!("bar{index}");
        match (value >> 1) & 3 {
            0 => {
                let len = bar_len(u64::from(value & !0xf) | !0xffff_ffff);
                let len = u32::try_from(len).map_err(|_| unsupported)?;
                let prefetchability = if value & 8 != 0 {
                    Prefetchability::Prefetchable
                } else {
                    Prefetchability::NonPrefetchable
                };
                let region = register_mmio.new_io_region(&name, len.into());
                bars = bars.bar32(bar, len, prefetchability, BarMemoryKind::Intercept(region));
                index += 1;
            }
            2 => {
                let high = *probed.get(index + 1).ok_or(unsupported)?;
                let len = bar_len(u64::from(high) << 32 | u64::from(value & !0xf));
                // OpenVMM's 64-bit BARs are always reported as prefetchable.
                let region = register_mmio.new_io_region(&name, len);
                bars = bars.bar64(bar, len, BarMemoryKind::Intercept(region));
                index += 2;
            }
            _ => return Err(unsupported),
        }
    }
    Ok(bars)
}

impl FlexIovPciDevice {
    /// Loads and initializes the UMED and creates the PCI device.
    pub fn new(
        config: FlexIovPciDeviceConfig<'_>,
        dma_target: &DmaTarget,
        register_mmio: &mut dyn RegisterMmioIntercept,
    ) -> Result<Self, NewDeviceError> {
        let platform = Arc::new(Platform {
            guest_memory: dma_target.guest_memory().clone(),
            msi: dma_target.msi_target().clone(),
        });
        let mut umed = UmedDevice::load(config.dll_path, config.clsid)?;
        umed.initialize(platform, config.vm_info)?;
        umed.set_configuration(config.configuration)?;
        let details = umed.device_details()?;
        tracing::info!(?details, "UMED device details");
        let bars = device_bars(&details.probed_bars, register_mmio)?;
        let pnp = details.pnp_id;
        let cfg_space = ConfigSpaceType0Emulator::new(
            HardwareIds {
                vendor_id: pnp.vendor_id,
                device_id: pnp.device_id,
                revision_id: pnp.revision_id,
                prog_if: ProgrammingInterface(pnp.prog_if),
                sub_class: Subclass(pnp.sub_class),
                base_class: ClassCode(pnp.base_class),
                type0_sub_vendor_id: pnp.sub_vendor_id,
                type0_sub_system_id: pnp.sub_system_id,
            },
            Vec::new(),
            Vec::new(),
            bars,
        );
        Ok(Self {
            cfg_space,
            umed,
            running: false,
        })
    }

    fn read_umed_config(&self, offset: u16) -> u32 {
        self.umed.read_config(offset).unwrap_or_else(|err| {
            tracelimit::warn_ratelimited!(
                offset,
                error = &err as &dyn std::error::Error,
                "UMED config read failed"
            );
            !0
        })
    }

    fn write_umed_config(&self, offset: u16, value: ByteEnabledDwordWrite) {
        let value = if value.is_full() {
            value.merge(0)
        } else {
            value.merge(self.read_umed_config(offset))
        };
        if let Err(err) = self.umed.write_config(offset, value) {
            tracelimit::warn_ratelimited!(
                offset,
                value,
                error = &err as &dyn std::error::Error,
                "UMED config write failed"
            );
        }
    }

    fn read_header(&self, offset: u16) -> Result<u32, IoError> {
        let mut value = 0;
        match self.cfg_space.read_byte_enabled(
            offset,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
        ) {
            IoResult::Ok => Ok(value),
            IoResult::Err(err) => Err(err),
            IoResult::Defer(_) => unreachable!("config space emulator does not defer"),
        }
    }
}

impl ChangeDeviceState for FlexIovPciDevice {
    fn start(&mut self) {
        if self.running {
            return;
        }
        match self.umed.start() {
            Ok(()) => self.running = true,
            Err(err) => tracing::error!(
                error = &err as &dyn std::error::Error,
                "failed to start UMED"
            ),
        }
    }

    async fn stop(&mut self) {
        if !std::mem::take(&mut self.running) {
            return;
        }
        if let Err(err) = self.umed.stop() {
            tracing::error!(
                error = &err as &dyn std::error::Error,
                "failed to stop UMED"
            );
        }
    }

    async fn reset(&mut self) {
        self.cfg_space.reset();
    }

    async fn teardown(mut self) {
        self.stop().await;
        if let Err(err) = self.umed.teardown() {
            tracing::error!(
                error = &err as &dyn std::error::Error,
                "UMED teardown failed"
            );
        }
    }
}

impl ChipsetDevice for FlexIovPciDevice {
    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        Some(self)
    }

    fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
        Some(self)
    }
}

impl MmioIntercept for FlexIovPciDevice {
    fn mmio_read(&mut self, addr: u64, data: &mut [u8]) -> IoResult {
        let Some((bar, offset)) = self.cfg_space.find_bar(addr) else {
            return IoResult::Err(IoError::InvalidRegister);
        };
        if let Err(err) = self.umed.read_bar(BarSelector::Bar(bar), offset, data) {
            tracelimit::warn_ratelimited!(
                bar,
                offset,
                error = &err as &dyn std::error::Error,
                "UMED BAR read failed"
            );
            data.fill(!0);
        }
        IoResult::Ok
    }

    fn mmio_write(&mut self, addr: u64, data: &[u8]) -> IoResult {
        let Some((bar, offset)) = self.cfg_space.find_bar(addr) else {
            return IoResult::Err(IoError::InvalidRegister);
        };
        if let Err(err) = self.umed.write_bar(BarSelector::Bar(bar), offset, data) {
            tracelimit::warn_ratelimited!(
                bar,
                offset,
                error = &err as &dyn std::error::Error,
                "UMED BAR write failed"
            );
        }
        IoResult::Ok
    }
}

impl PciConfigSpace for FlexIovPciDevice {
    fn pci_cfg_read(&mut self, offset: u16, mut value: ByteEnabledDwordRead<'_>) -> IoResult {
        let v = match offset {
            COMMAND_STATUS => {
                let header = match self.read_header(offset) {
                    Ok(v) => v,
                    Err(err) => return IoResult::Err(err),
                };
                // Command from the local emulator, status from the UMED.
                (header & 0xffff) | (self.read_umed_config(offset) & 0xffff_0000)
            }
            CAPABILITIES_PTR => self.read_umed_config(offset) & 0xff,
            HEADER_END.. => self.read_umed_config(offset),
            _ => match self.read_header(offset) {
                Ok(v) => v,
                Err(err) => return IoResult::Err(err),
            },
        };
        value.set(v);
        IoResult::Ok
    }

    fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> IoResult {
        match offset {
            COMMAND_STATUS => {
                // The UMED tracks the command register (memory decode, bus
                // master) and owns the status register.
                self.write_umed_config(offset, value);
                self.cfg_space.write_byte_enabled(offset, value)
            }
            HEADER_END.. => {
                self.write_umed_config(offset, value);
                IoResult::Ok
            }
            _ => self.cfg_space.write_byte_enabled(offset, value),
        }
    }
}

impl SaveRestore for FlexIovPciDevice {
    type SavedState = SavedStateNotSupported;

    fn save(&mut self) -> Result<Self::SavedState, SaveError> {
        Err(SaveError::NotSupported)
    }

    fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
        match state {}
    }
}
