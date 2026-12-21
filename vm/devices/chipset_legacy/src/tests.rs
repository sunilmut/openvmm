// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared test helpers for legacy PC chipset devices.

use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigByteEnable;
use chipset_device::pci::PciConfigSpace;
use chipset_device::pio::ControlPortIoIntercept;
use chipset_device::pio::PortIoIntercept;
use chipset_device::pio::RegisterPortIoIntercept;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use vmcore::device_state::ChangeDeviceState;
use vmcore::save_restore::SaveRestore;

const UNMAPPED_PORT: u32 = u32::MAX;

fn pci_read(device: &mut dyn ChipsetDevice, offset: u16) -> u32 {
    let mut value = 0;
    device
        .supports_pci()
        .expect("device must expose PCI configuration to the chipset")
        .pci_cfg_read(
            offset,
            ByteEnabledDwordRead::new(&mut value, PciConfigByteEnable::FULL),
        )
        .unwrap();
    value
}

fn pci_write(device: &mut dyn ChipsetDevice, offset: u16, value: u32) {
    device
        .supports_pci()
        .expect("device must expose PCI configuration to the chipset")
        .pci_cfg_write(offset, ByteEnabledDwordWrite::with_all_bytes_enabled(value))
        .unwrap();
}

pub(crate) fn read8(device: &mut dyn ChipsetDevice, port: u16) -> u8 {
    let mut value = [0];
    device
        .supports_pio()
        .expect("device must expose port I/O to the chipset")
        .io_read(port, &mut value)
        .unwrap();
    value[0]
}

pub(crate) fn write8(device: &mut dyn ChipsetDevice, port: u16, value: u8) {
    device
        .supports_pio()
        .expect("device must expose port I/O to the chipset")
        .io_write(port, &[value])
        .unwrap();
}

#[derive(Default)]
struct PioRegistrar {
    regions: Vec<Arc<PioRegion>>,
}

struct PioRegion {
    name: String,
    len: u16,
    base: AtomicU32,
}

impl PioRegion {
    fn base(&self) -> Option<u16> {
        let raw = self.base.load(Ordering::SeqCst);
        (raw != UNMAPPED_PORT).then_some(raw as u16)
    }
}

struct PioControl(Arc<PioRegion>);

impl RegisterPortIoIntercept for PioRegistrar {
    fn new_io_region(&mut self, name: &str, len: u16) -> Box<dyn ControlPortIoIntercept> {
        let region = Arc::new(PioRegion {
            name: name.into(),
            len,
            base: AtomicU32::new(UNMAPPED_PORT),
        });
        self.regions.push(region.clone());
        Box::new(PioControl(region))
    }
}

impl PioRegistrar {
    fn base(&self, name: &str) -> Option<u16> {
        self.regions
            .iter()
            .find_map(|region| (region.name == name).then(|| region.base()))
            .expect("region must have been registered")
    }
}

impl ControlPortIoIntercept for PioControl {
    fn region_name(&self) -> &str {
        &self.0.name
    }
    fn map(&mut self, addr: u16) {
        self.0.base.store(u32::from(addr), Ordering::SeqCst);
    }
    fn unmap(&mut self) {
        self.0.base.store(UNMAPPED_PORT, Ordering::SeqCst);
    }
    fn addr(&self) -> Option<u16> {
        self.0.base()
    }
    fn len(&self) -> u16 {
        self.0.len
    }
    fn offset_of(&self, addr: u16) -> Option<u16> {
        addr.checked_sub(self.0.base()?)
            .filter(|offset| *offset < self.0.len)
    }
}

mod bridges;
mod legacy_io;
mod power;
mod super_io;
