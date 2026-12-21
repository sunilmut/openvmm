// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PIIX4 PCI bus CF9 reset and UHCI stub behavior tests.

use super::*;
use crate::piix4_pci_bus::Piix4PciBus;
use crate::piix4_uhci::Piix4UsbUhciStub;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

fn make_pci_bus() -> (Piix4PciBus, PioRegistrar, Arc<AtomicUsize>) {
    let mut ports = PioRegistrar::default();
    let resets = Arc::new(AtomicUsize::new(0));
    let recorded = resets.clone();
    let dev = Piix4PciBus::new(
        &mut ports,
        Box::new(move || {
            recorded.fetch_add(1, Ordering::SeqCst);
        }),
    );
    (dev, ports, resets)
}

const UHCI_STUB_REGS: [(u16, u32); 8] = [
    (0, u32::MAX),
    (4, 0x02800000),
    (8, 0),
    (0xc, 0),
    (0x20, 0),
    (0x3c, 0x4ff),
    (0x30, 0),
    (0x80, 0),
];

fn read_u32_port(device: &mut Piix4PciBus, port: u16) -> [u8; 4] {
    let mut value = [0; 4];
    device.io_read(port, &mut value).unwrap();
    value
}

// Test: Access CF9 directly and via the wider 0xcf8 PCI address register.
// Expected: Only 1-byte CF9 reset bits trigger reset; 0xcf8/0xcfc work.
#[test]
fn pci_reset_port_does_not_intercept_wide_pci_address_accesses() {
    let (mut device, ports, resets) = make_pci_bus();
    assert_eq!(ports.base("addr"), Some(0xcf8));
    assert_eq!(ports.base("data"), Some(0xcfc));
    let address = 0x80000600u32.to_le_bytes();
    device.io_write(0xcf8, &address).unwrap();
    assert_eq!(read8(&mut device, 0xcf9), 0);
    assert_eq!(resets.load(Ordering::SeqCst), 0);
    write8(&mut device, 0xcf9, 1);
    assert_eq!(resets.load(Ordering::SeqCst), 0);
    for command in [2, 4, 6] {
        write8(&mut device, 0xcf9, command);
    }
    assert_eq!(resets.load(Ordering::SeqCst), 3);
    assert_eq!(read_u32_port(&mut device, 0xcf8), address);
    assert_eq!(read_u32_port(&mut device, 0xcfc), [0xff; 4]);
}

// Test: Save PCI address latch, reset source, and restore into a new bus.
// Expected: 0xcf8 latch restores and CF9 resets target only the new callback.
#[test]
fn pci_bus_restore_preserves_address_latch_and_resets_new_target() {
    let (mut device, _, resets) = make_pci_bus();
    let address = 0x80000600u32.to_le_bytes();
    device.io_write(0xcf8, &address).unwrap();
    let saved = device.save().unwrap();
    pal_async::local::block_on(device.reset());
    assert_eq!(read_u32_port(&mut device, 0xcf8), [0; 4]);
    let (mut restored, _, restored_resets) = make_pci_bus();
    restored.restore(saved).unwrap();
    assert_eq!(read_u32_port(&mut restored, 0xcf8), address);
    assert_eq!(restored_resets.load(Ordering::SeqCst), 0);
    write8(&mut restored, 0xcf9, 6);
    assert_eq!(restored_resets.load(Ordering::SeqCst), 1);
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

// Test: Probe and try to program the deliberately hidden UHCI stub.
// Expected: ID stays absent and all stub registers stay hardwired on restore.
#[test]
fn usb_stub_remains_hidden_after_configuration_writes_and_restore() {
    let mut device = Piix4UsbUhciStub::new();
    for (offset, expected) in UHCI_STUB_REGS {
        assert_eq!(pci_read(&mut device, offset), expected);
        pci_write(&mut device, offset, u32::MAX);
        assert_eq!(pci_read(&mut device, offset), expected);
    }
    let saved = device.save().unwrap();
    pal_async::local::block_on(device.reset());
    let mut device = Piix4UsbUhciStub::new();
    device.restore(saved).unwrap();
    for (offset, expected) in UHCI_STUB_REGS {
        assert_eq!(pci_read(&mut device, offset), expected);
    }
}
