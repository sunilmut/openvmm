// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Winbond 83977 Super I/O handshake, register isolation, and FDC tests.

use super::*;
use crate::winbond83977_sio::MaybeStubFloppyDiskController;
use crate::winbond83977_sio::Winbond83977FloppySioDevice;
use floppy::DriveRibbon;
use guestmem::GuestMemory;
use vmcore::isa_dma_channel::FloatingDmaChannel;
use vmcore::line_interrupt::LineInterrupt;

type StubSio = Winbond83977FloppySioDevice<floppy_pcat_stub::StubFloppyDiskController>;

const LOGICAL_DEV_REGS: [(u8, u8); 15] = [
    (0x30, 1),
    (0x60, 0x12),
    (0x61, 0x34),
    (0x62, 0x56),
    (0x63, 0x78),
    (0x70, 5),
    (0x72, 7),
    (0x74, 1),
    (0x75, 3),
    (0xf0, 0xa0),
    (0xf1, 0xa1),
    (0xf2, 0xa2),
    (0xf3, 0xa3),
    (0xf4, 0xa4),
    (0xf5, 0xa5),
];

fn new_sio<Fdc: MaybeStubFloppyDiskController>() -> Winbond83977FloppySioDevice<Fdc> {
    let mut ports = PioRegistrar::default();
    Winbond83977FloppySioDevice::new(
        GuestMemory::allocate(4096),
        LineInterrupt::detached(),
        &mut ports,
        DriveRibbon::None,
        DriveRibbon::None,
        Box::new(FloatingDmaChannel),
        Box::new(FloatingDmaChannel),
    )
    .unwrap()
}

fn enter(device: &mut StubSio) {
    write8(device, 0x3f0, 0x87);
    write8(device, 0x3f0, 0x87);
}

fn config_read(device: &mut StubSio, register: u8) -> u8 {
    write8(device, 0x3f0, register);
    read8(device, 0x3f1)
}

fn config_write(device: &mut StubSio, register: u8, value: u8) {
    write8(device, 0x3f0, register);
    write8(device, 0x3f1, value);
}

fn assert_sio_bad_io(device: &mut StubSio) {
    for port in [0x3f0, 0x3f1, 0x370, 0x371] {
        assert!(matches!(
            device.io_read(port, &mut [0; 2]),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
        assert!(matches!(
            device.io_write(port, &[]),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
    }
    assert!(matches!(
        device.io_read(0x380, &mut [0]),
        IoResult::Err(IoError::InvalidRegister)
    ));
    assert!(matches!(
        device.io_write(0x380, &[0]),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

fn program_logical_dev_two(device: &mut StubSio) {
    enter(device);
    config_write(device, 0x07, 2);
    for (register, value) in LOGICAL_DEV_REGS {
        config_write(device, register, value);
        assert_eq!(config_read(device, register), value);
    }
}

// Test: Interrupt SIO unlock and use both mirrored configuration ports.
// Expected: Incomplete handshakes fall back to floppy; invalid accesses error.
#[test]
fn sio_handshake_and_mirrored_ports_preserve_floppy_fallback() {
    let mut device = new_sio::<floppy_pcat_stub::StubFloppyDiskController>();
    assert_eq!(read8(&mut device, 0x3f1), 0xfc);
    write8(&mut device, 0x3f0, 0x87);
    assert_eq!(read8(&mut device, 0x3f1), 0xfc);
    write8(&mut device, 0x3f0, 0x87);
    write8(&mut device, 0x3f0, 0x20);
    assert_eq!(read8(&mut device, 0x3f1), 0xfc);
    write8(&mut device, 0x370, 0x87);
    write8(&mut device, 0x3f0, 0x87);
    assert_eq!(config_read(&mut device, 0x20), 0x97);
    write8(&mut device, 0x370, 0x21);
    assert_eq!(read8(&mut device, 0x371), 0x71);
    write8(&mut device, 0x370, 0xaa);
    assert_eq!(read8(&mut device, 0x371), 0xfc);
    assert_sio_bad_io(&mut device);
}

const UNSUPPORTED_DEV_CASES: [(u8, u8, u8, u8); 4] = [
    (0xff, 0x60, 0xff, 0),
    (1, 0x30, 1, 0),
    (2, 0x30, 0xfe, 0),
    (2, 0x30, 3, 1),
];

fn assert_floppy_dors(device: &mut StubSio, primary: u8, secondary: u8) {
    assert_eq!(read8(device, 0x3f2), primary);
    assert_eq!(read8(device, 0x372), secondary);
}

// Test: Configure one logical device and save/restore the SIO + FDC aggregate.
// Expected: Other devices stay isolated; restore retains SIO and FDC state.
#[test]
fn sio_logical_device_configuration_and_floppy_state_survive_restore() {
    let mut device = new_sio::<floppy_pcat_stub::StubFloppyDiskController>();
    write8(&mut device, 0x3f2, 0x1c);
    write8(&mut device, 0x372, 0x2c);
    program_logical_dev_two(&mut device);
    assert_eq!(config_read(&mut device, 0x71), 2);
    assert_eq!(config_read(&mut device, 0x73), 2);
    config_write(&mut device, 0x07, 3);
    assert_eq!(config_read(&mut device, 0x60), 2);
    assert_eq!(config_read(&mut device, 0x61), 0xf8);
    config_write(&mut device, 0x07, 2);
    assert_eq!(config_read(&mut device, 0xf5), 0xa5);
    let saved = device.save().unwrap();
    pal_async::local::block_on(device.reset());
    enter(&mut device);
    config_write(&mut device, 0x07, 2);
    assert_eq!(config_read(&mut device, 0x60), 3);
    assert_floppy_dors(&mut device, 0, 0);
    let mut restored = new_sio::<floppy_pcat_stub::StubFloppyDiskController>();
    restored.restore(saved).unwrap();
    assert_eq!(read8(&mut restored, 0x3f1), 0xa5);
    for (register, expected) in LOGICAL_DEV_REGS {
        assert_eq!(config_read(&mut restored, register), expected);
    }
    assert_floppy_dors(&mut restored, 0x1c, 0x2c);
}

// Test: Restore a partial unlock sequence and probe unsupported device IDs.
// Expected: Handshake progress restores; invalid/parallel selections stay off.
#[test]
fn sio_restores_handshake_and_ignores_unsupported_device_configuration() {
    let mut device = new_sio::<floppy_pcat_stub::StubFloppyDiskController>();
    write8(&mut device, 0x3f0, 0x87);
    let saved = device.save().unwrap();
    pal_async::local::block_on(device.reset());
    let mut device = new_sio::<floppy_pcat_stub::StubFloppyDiskController>();
    device.restore(saved).unwrap();
    write8(&mut device, 0x3f0, 0x87);
    assert_eq!(config_read(&mut device, 0x20), 0x97);
    config_write(&mut device, 0x20, 0);
    assert_eq!(config_read(&mut device, 0x20), 0x97);
    config_write(&mut device, 0x22, 0xff);
    config_write(&mut device, 0x24, 0xc4);
    for (dev_id, reg, write_val, read_exp) in UNSUPPORTED_DEV_CASES {
        config_write(&mut device, 0x07, dev_id);
        config_write(&mut device, reg, write_val);
        assert_eq!(config_read(&mut device, reg), read_exp);
    }
    write8(&mut device, 0x3f0, 0xaa);
    let idle = device.save().unwrap();
    let mut restored = new_sio::<floppy_pcat_stub::StubFloppyDiskController>();
    enter(&mut restored);
    restored.restore(idle).unwrap();
    assert_eq!(read8(&mut restored, 0x3f1), 0xfc);
}

// Test: Leave VERSION replies pending on both full floppy controllers.
// Expected: Consuming primary reply leaves secondary reply intact.
#[test]
fn sio_forwards_commands_to_both_full_floppy_controllers() {
    let mut device = new_sio::<floppy::FloppyDiskController>();
    for base in [0x3f0, 0x370] {
        write8(&mut device, base + 2, 4);
        write8(&mut device, base + 5, 0x10);
    }
    assert_eq!(read8(&mut device, 0x3f4) & 0xc0, 0xc0);
    assert_eq!(read8(&mut device, 0x374) & 0xc0, 0xc0);
    assert_eq!(read8(&mut device, 0x3f5), 0x90);
    assert_eq!(read8(&mut device, 0x3f4) & 0xc0, 0x80);
    assert_eq!(read8(&mut device, 0x374) & 0xc0, 0xc0);
    assert_eq!(read8(&mut device, 0x375), 0x90);
    assert_eq!(read8(&mut device, 0x374) & 0xc0, 0x80);
}
