// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PIIX4 power management BAR, resource register, ACPI, and ET command tests.

use super::*;
use crate::piix4_pm::Piix4Pm;
use chipset::pm::PowerAction;
use chipset::pm::PowerManagementDevice;
use chipset_device::ChipsetDevice;
use chipset_device::interrupt::LineInterruptTarget;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::line_interrupt::LineSetTarget;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;

#[derive(Default)]
struct Sci(AtomicBool);

impl LineSetTarget for Sci {
    fn set_irq(&self, _vector: u32, high: bool) {
        self.0.store(high, Ordering::SeqCst);
    }
}

struct TestPm {
    pool: pal_async::DefaultPool,
    _time: VmTimeKeeper,
    device: Piix4Pm,
    ports: PioRegistrar,
    actions: mpsc::Receiver<PowerAction>,
    sci: Arc<Sci>,
}

impl TestPm {
    fn new() -> Self {
        let mut pool = pal_async::DefaultPool::new();
        let driver = pool.driver();
        let time = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let source = pool.run_until(time.builder().build(&driver)).unwrap();
        let mut ports = PioRegistrar::default();
        let (tx, actions) = mpsc::channel();
        let sci = Arc::new(Sci::default());
        let inner = PowerManagementDevice::new(
            Box::new(move |action| tx.send(action).unwrap()),
            LineInterrupt::new_with_target("sci", sci.clone(), 9),
            &mut ports,
            source.access("piix4-pm"),
            None,
            None,
            None,
        );
        let device = Piix4Pm::new(inner, &mut ports);
        Self {
            pool,
            _time: time,
            device,
            ports,
            actions,
            sci,
        }
    }

    fn drain_actions(&self) -> Vec<PowerAction> {
        self.actions.try_iter().collect()
    }
}

fn assert_invalid_pm_cfg(device: &mut Piix4Pm, offset: u16) {
    let mut val = 0;
    let rd = ByteEnabledDwordRead::new(&mut val, PciConfigByteEnable::FULL);
    assert!(matches!(
        device.pci_cfg_read(offset, rd),
        IoResult::Err(IoError::InvalidRegister)
    ));
    let wr = ByteEnabledDwordWrite::with_all_bytes_enabled(0);
    assert!(matches!(
        device.pci_cfg_write(offset, wr),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

// Test: Program PM BAR and enable bits with byte-enable filtering.
// Expected: Dynamic I/O registration tracks BAR address and enable state.
#[test]
fn pm_bar_and_enable_bits_control_registered_io_ranges() {
    let mut pm = TestPm::new();
    assert_eq!(pm.ports.base("control"), Some(0xb2));
    assert_eq!(pm.ports.base("status"), Some(0xb3));
    assert_eq!(pm.ports.base("dynamic"), None);
    assert_eq!(pci_read(&mut pm.device, 0), 0x71138086);
    assert_eq!(pci_read(&mut pm.device, 4), 0x02800000);
    assert_eq!(pci_read(&mut pm.device, 0x3c) & 0xff00, 0x100);
    pci_write(&mut pm.device, 0x80, 1);
    assert_eq!(pm.ports.base("dynamic"), None);
    pci_write(&mut pm.device, 0x40, 0x403);
    assert_eq!(pci_read(&mut pm.device, 0x40), 0x401);
    assert_eq!(pm.ports.base("dynamic"), Some(0x400));
    let b2 = ByteEnabledDwordWrite::new(0, PciConfigByteEnable::BYTE2);
    pm.device.pci_cfg_write(0x80, b2).unwrap();
    assert_eq!(pm.ports.base("dynamic"), Some(0x400));
    pci_write(&mut pm.device, 0x80, 0);
    pci_write(&mut pm.device, 0x40, 0x800);
    assert_eq!(pm.ports.base("dynamic"), None);
}

// Test: Save PM BAR, command, and status registers, reset, and restore.
// Expected: Reset unmaps dynamic ports; restore remaps and recovers registers.
#[test]
fn pm_bar_enable_and_status_survive_reset_and_restore() {
    let mut pm = TestPm::new();
    pci_write(&mut pm.device, 0x40, 0x800);
    pci_write(&mut pm.device, 0x80, 1);
    pci_write(&mut pm.device, 4, 1);
    let b1 = ByteEnabledDwordWrite::new(0, PciConfigByteEnable::BYTE1);
    pm.device.pci_cfg_write(4, b1).unwrap();
    write8(&mut pm.device, 0xb3, 0x5a);
    let saved = pm.device.save().unwrap();
    pm.pool.run_until(pm.device.reset());
    assert_eq!(pm.ports.base("dynamic"), None);
    assert_eq!(pci_read(&mut pm.device, 4), 0x02800000);
    assert_eq!(read8(&mut pm.device, 0xb3), 0);
    let mut restored = TestPm::new();
    restored.device.restore(saved).unwrap();
    assert_eq!(restored.ports.base("dynamic"), Some(0x800));
    assert_eq!(pci_read(&mut restored.device, 0x80), 1);
    assert_eq!(pci_read(&mut restored.device, 4), 0x02800001);
    assert_eq!(read8(&mut restored.device, 0xb3), 0x5a);
}

// Test: Partially write PM resource registers and round-trip saved state.
// Expected: Disabled byte lanes stay intact and invalid offset 0xfc errors.
#[test]
fn pm_resource_registers_honor_byte_enables_and_saved_state() {
    let mut pm = TestPm::new();
    for offset in (0x44..=0x7c).step_by(4) {
        pci_write(&mut pm.device, offset, 0x12345600 | u32::from(offset));
        let w = ByteEnabledDwordWrite::new(0x00ab0000, PciConfigByteEnable::BYTE2);
        pm.device.pci_cfg_write(offset, w).unwrap();
        assert_eq!(
            pci_read(&mut pm.device, offset),
            0x12ab5600 | u32::from(offset)
        );
    }
    for offset in [0x90, 0xd0] {
        pci_write(&mut pm.device, offset, u32::MAX);
        assert_eq!(pci_read(&mut pm.device, offset), 0);
    }
    let saved = pm.device.save().unwrap();
    pm.pool.run_until(pm.device.reset());
    let mut restored = TestPm::new();
    restored.device.restore(saved).unwrap();
    for offset in (0x44..=0x7c).step_by(4) {
        assert_eq!(
            pci_read(&mut restored.device, offset),
            0x12ab5600 | u32::from(offset)
        );
    }
    assert_invalid_pm_cfg(&mut restored.device, 0xfc);
}

// Test: Enable ACPI via BIOS control port and raise/clear a GPE SCI.
// Expected: ACPI enable requires bit 25; GPE asserts SCI until acknowledged.
#[test]
fn pm_bios_commands_enable_acpi_and_route_gpe_sci() {
    let mut pm = TestPm::new();
    pci_write(&mut pm.device, 0x40, 0x400);
    pci_write(&mut pm.device, 0x80, 1);
    write8(&mut pm.device, 0xb2, 0xe1);
    assert_eq!(read8(&mut pm.device, 0x404) & 1, 0);
    pci_write(&mut pm.device, 0x58, 1 << 25);
    write8(&mut pm.device, 0xb2, 0xe1);
    assert_eq!(read8(&mut pm.device, 0x404) & 1, 1);
    assert_eq!(read8(&mut pm.device, 0x402) & 1, 1);
    write8(&mut pm.device, 0x40e, 1);
    pm.device
        .supports_line_interrupt_target()
        .unwrap()
        .set_irq(0, true);
    assert_eq!(read8(&mut pm.device, 0x40c) & 1, 1);
    assert!(pm.sci.0.load(Ordering::SeqCst));
    pm.device.set_irq(0, false);
    write8(&mut pm.device, 0x40c, 1);
    assert!(!pm.sci.0.load(Ordering::SeqCst));
    write8(&mut pm.device, 0xb2, 0x1e);
    assert_eq!(read8(&mut pm.device, 0x404) & 1, 0);
}

// Test: Probe oversized I/O on BIOS ports and issue 1-byte ET power-off.
// Expected: Oversized accesses are ignored; 1-byte E then T triggers PowerOff.
#[test]
fn pm_bios_ports_ignore_oversized_io_and_trigger_power_off() {
    let mut pm = TestPm::new();
    for port in [0xb2, 0xb3] {
        let before = read8(&mut pm.device, port);
        pm.device.io_write(port, b"ET").unwrap();
        let mut value = [0x5a; 2];
        pm.device.io_read(port, &mut value).unwrap();
        assert_eq!(value, [0x5a; 2]);
        assert_eq!(read8(&mut pm.device, port), before);
    }
    assert!(pm.drain_actions().is_empty());
    write8(&mut pm.device, 0xb2, b'E');
    write8(&mut pm.device, 0xb2, b'T');
    assert!(matches!(
        pm.drain_actions().as_slice(),
        [PowerAction::PowerOff]
    ));
}

// Test: Interrupt BIOS ET sequence, checkpoint prefix, and reset in-progress.
// Expected: Only consecutive E/T triggers power-off; restore keeps prefix.
#[test]
fn pm_power_off_sequence_requires_consecutive_bytes_across_restore() {
    let mut original = TestPm::new();
    for byte in *b"TEXT" {
        write8(&mut original.device, 0xb2, byte);
    }
    assert!(original.drain_actions().is_empty());
    write8(&mut original.device, 0xb2, b'E');
    let saved = original.device.save().unwrap();
    let mut restored = TestPm::new();
    restored.device.restore(saved).unwrap();
    assert_eq!(read8(&mut restored.device, 0xb2), b'E');
    assert!(restored.drain_actions().is_empty());
    write8(&mut restored.device, 0xb2, b'T');
    assert!(matches!(
        restored.drain_actions().as_slice(),
        [PowerAction::PowerOff]
    ));
    assert!(original.drain_actions().is_empty());
    write8(&mut original.device, 0xb2, b'E');
    original.pool.run_until(original.device.reset());
    write8(&mut original.device, 0xb2, b'T');
    assert!(original.drain_actions().is_empty());
}
