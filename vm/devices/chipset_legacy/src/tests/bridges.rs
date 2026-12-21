// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host PCI bridge PAM/SMRAM and PIIX4 PCI-ISA bridge behavior tests.

use super::*;
use crate::i440bx_host_pci_bridge::AdjustGpaRange;
use crate::i440bx_host_pci_bridge::GpaState;
use crate::i440bx_host_pci_bridge::HostPciBridge;
use crate::piix4_pci_isa_bridge::PciIsaBridge;
use memory_range::MemoryRange;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::mpsc;

struct Mappings(mpsc::Sender<(MemoryRange, GpaState)>);

impl AdjustGpaRange for Mappings {
    fn adjust_gpa_range(&mut self, range: MemoryRange, state: GpaState) {
        self.0.send((range, state)).unwrap();
    }
}

fn drain<T>(rx: &mpsc::Receiver<T>) -> Vec<T> {
    rx.try_iter().collect()
}

fn make_host_bridge(
    is_restoring: bool,
) -> (HostPciBridge, mpsc::Receiver<(MemoryRange, GpaState)>) {
    let (tx, rx) = mpsc::channel();
    (HostPciBridge::new(Box::new(Mappings(tx)), is_restoring), rx)
}

fn make_isa_bridge() -> (PciIsaBridge, Arc<AtomicUsize>, mpsc::Receiver<bool>) {
    let resets = Arc::new(AtomicUsize::new(0));
    let r = resets.clone();
    let (tx, rx) = mpsc::channel();
    let dev = PciIsaBridge::new(
        Box::new(move || {
            r.fetch_add(1, Ordering::SeqCst);
        }),
        Box::new(move |enabled| tx.send(enabled).unwrap()),
    );
    (dev, resets, rx)
}

fn assert_invalid_cfg(device: &mut dyn PciConfigSpace, offset: u16) {
    let mut value = 0;
    assert!(matches!(
        device.pci_cfg_read(
            offset,
            ByteEnabledDwordRead::new(&mut value, PciConfigByteEnable::FULL)
        ),
        IoResult::Err(IoError::InvalidRegister)
    ));
    assert!(matches!(
        device.pci_cfg_write(offset, ByteEnabledDwordWrite::with_all_bytes_enabled(0)),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

fn expected_alternating_pam_mappings() -> Vec<(MemoryRange, GpaState)> {
    (0..13)
        .filter_map(|index| {
            let state = match (index + 1) % 4 {
                0 => return None,
                1 => GpaState::WriteProtected,
                2 => GpaState::WriteOnly,
                _ => GpaState::Writable,
            };
            let range = if index == 0 {
                0xf0000..0x100000
            } else {
                let start = 0xc0000 + (index - 1) * 0x4000;
                start..start + 0x4000
            };
            Some((MemoryRange::new(range), state))
        })
        .collect()
}

fn expected_wp_pam_mappings() -> Vec<(MemoryRange, GpaState)> {
    std::iter::once((MemoryRange::new(0xa0000..0xc0000), GpaState::Mmio))
        .chain(std::iter::once((
            MemoryRange::new(0xf0000..0x100000),
            GpaState::WriteProtected,
        )))
        .chain((0..12).map(|index| {
            let start = 0xc0000 + index * 0x4000;
            (
                MemoryRange::new(start..start + 0x4000),
                GpaState::WriteProtected,
            )
        }))
        .collect()
}

const HOST_RO_ZERO_OFFSETS: [u16; 15] = [
    0x50, 0x54, 0x68, 0x74, 0x7c, 0x90, 0xa0, 0xa4, 0xa8, 0xb0, 0xb4, 0xb8, 0xbc, 0xf0, 0xf4,
];

const ISA_RW_MASKS: [(u16, u32); 6] = [
    (0x60, u32::MAX),
    (0xa0, 0x00ff001f),
    (0xa4, u32::MAX),
    (0xa8, u32::MAX),
    (0xac, u32::MAX),
    (0x80, u32::MAX),
];

const ISA_IMMUTABLE_REGS: [(u16, u32); 10] = [
    (0x4c, 0x3004d),
    (0x64, 0xd0),
    (0x68, 0x200),
    (0x70, 0),
    (0x74, 0),
    (0x78, 0),
    (0x90, 0),
    (0x94, 0),
    (0xb0, 0),
    (0xc8, 0x25000000),
];

// Test: Program all PAM regions into alternating ROM and RAM protection modes.
// Expected: Only changed ranges remap with their documented address and mode.
#[test]
fn host_pam_registers_apply_each_regions_memory_protection() {
    let (mut device, rx) = make_host_bridge(false);
    let initial = drain(&rx);
    assert_eq!(initial.len(), 14);
    assert_eq!(
        initial[0],
        (MemoryRange::new(0xa0000..0xc0000), GpaState::Mmio)
    );
    assert!(initial[1..].iter().all(|(_, s)| *s == GpaState::Mmio));
    let mut pam = 3u64;
    for index in 0..13 {
        pam |= (((index + 1) % 4) as u64) << ((index + 3) * 4);
    }
    pci_write(&mut device, 0x58, pam as u32);
    pci_write(&mut device, 0x5c, (pam >> 32) as u32);
    assert_eq!(pci_read(&mut device, 0x58), pam as u32);
    assert_eq!(pci_read(&mut device, 0x5c), (pam >> 32) as u32);
    assert_eq!(drain(&rx), expected_alternating_pam_mappings());
    pci_write(&mut device, 0x58, pam as u32);
    pci_write(&mut device, 0x5c, (pam >> 32) as u32);
    assert!(drain(&rx).is_empty());
}

// Test: Exercise host bridge IDs, byte enables, SMRAM lock, and RO registers.
// Expected: Byte enables and SMRAM lock hold; read-only offsets stay zero.
#[test]
fn host_register_masks_and_smram_lock_enforce_write_rules() {
    let (mut device, rx) = make_host_bridge(true);
    assert!(drain(&rx).is_empty());
    assert_eq!(pci_read(&mut device, 0), 0x71928086);
    assert_eq!(pci_read(&mut device, 4), 0x02000006);
    assert_eq!(pci_read(&mut device, 0x78), 0x380a0000);
    assert_eq!(pci_read(&mut device, 0xf8), 0xf20);
    for offset in [0x60, 0x64, 0xd0, 0xd4] {
        pci_write(&mut device, offset, 0xaabbccdd);
        let w = ByteEnabledDwordWrite::new(0x00110000, PciConfigByteEnable::BYTE2);
        device.pci_cfg_write(offset, w).unwrap();
        assert_eq!(pci_read(&mut device, offset), 0xaa11ccdd);
    }
    pci_write(&mut device, 0x70, u32::MAX);
    assert_eq!(pci_read(&mut device, 0x70), 0x383a0000);
    pci_write(&mut device, 0x70, 0);
    assert_eq!(pci_read(&mut device, 0x70), 0x383a0000);
    for offset in HOST_RO_ZERO_OFFSETS {
        pci_write(&mut device, offset, u32::MAX);
        assert_eq!(pci_read(&mut device, offset), 0);
    }
    assert_invalid_cfg(&mut device, 0xfc);
}

// Test: Save modified host bridge state, reset source, restore into new peer.
// Expected: Restore reapplies all VGA/PAM mappings and saved registers.
#[test]
fn host_restore_reapplies_pam_mappings_and_saved_registers() {
    let (mut source, src_rx) = make_host_bridge(true);
    for offset in [0x60, 0x64, 0xd0, 0xd4] {
        pci_write(&mut source, offset, 0xaa11ccdd);
    }
    pci_write(&mut source, 0x70, u32::MAX);
    pci_write(&mut source, 0x58, 0x11111003);
    pci_write(&mut source, 0x5c, 0x11111111);
    let saved = source.save().unwrap();
    pal_async::local::block_on(source.reset());
    assert_eq!(
        (pci_read(&mut source, 0xd0), pci_read(&mut source, 0x70)),
        (0, 0x38020000)
    );
    let _ = drain(&src_rx);
    let (mut restored, dst_rx) = make_host_bridge(true);
    assert!(drain(&dst_rx).is_empty());
    restored.restore(saved).unwrap();
    for offset in [0x60, 0x64, 0xd0, 0xd4] {
        assert_eq!(pci_read(&mut restored, offset), 0xaa11ccdd);
    }
    assert_eq!(pci_read(&mut restored, 0x58), 0x11111003);
    assert_eq!(pci_read(&mut restored, 0x5c), 0x11111111);
    assert_eq!(pci_read(&mut restored, 0x70), 0x383a0000);
    assert_eq!(drain(&dst_rx), expected_wp_pam_mappings());
    assert!(drain(&src_rx).is_empty());
}

fn assert_invalid_io_reg(device: &mut dyn PortIoIntercept, port: u16) {
    assert!(matches!(
        device.io_write(port, &[0]),
        IoResult::Err(IoError::InvalidRegister)
    ));
    assert!(matches!(
        device.io_read(port, &mut [0]),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

// Test: Toggle fast A20, trigger reset, and probe legacy coprocessor ports.
// Expected: Callbacks fire on valid writes; oversized/invalid ports are safe.
#[test]
fn isa_legacy_ports_drive_a20_and_reset_without_accepting_oversized_writes() {
    let (mut device, resets, a20_rx) = make_isa_bridge();
    assert_eq!(read8(&mut device, 0x92), 0);
    write8(&mut device, 0x92, 2);
    assert_eq!(read8(&mut device, 0x92), 2);
    write8(&mut device, 0x92, 0);
    write8(&mut device, 0x92, 1);
    assert_eq!(drain(&a20_rx), [false, true]);
    assert_eq!(resets.load(Ordering::SeqCst), 1);
    let mut invalid = [0x5a; 2];
    device.io_read(0x92, &mut invalid).unwrap();
    device.io_write(0x92, &[1, 2]).unwrap();
    assert_eq!((invalid, resets.load(Ordering::SeqCst)), ([0x5a; 2], 1));
    for port in [0xf0, 0xf1] {
        for size in 1..=3 {
            let mut value = vec![0; size];
            device.io_read(port, &mut value).unwrap();
            assert!(value.iter().all(|v| *v == 0xff));
            device.io_write(port, &value).unwrap();
        }
    }
    assert_invalid_io_reg(&mut device, 0x93);
}

// Test: Verify ISA bridge PCI write masks and immutable identification words.
// Expected: Write masks apply, RO registers stay fixed, 0xfc is invalid.
#[test]
fn isa_configuration_masks_and_immutable_registers_hold() {
    let (mut device, resets, _a20_rx) = make_isa_bridge();
    assert_eq!(pci_read(&mut device, 0), 0x71108086);
    assert_eq!(pci_read(&mut device, 4), 0x02000007);
    for (offset, expected) in ISA_RW_MASKS {
        pci_write(&mut device, offset, u32::MAX);
        assert_eq!(pci_read(&mut device, offset), expected);
    }
    for (offset, expected) in ISA_IMMUTABLE_REGS {
        pci_write(&mut device, offset, 0);
        assert_eq!(pci_read(&mut device, offset), expected);
    }
    assert_eq!(pci_read(&mut device, 0xf8), 0xf30);
    assert_invalid_cfg(&mut device, 0xfc);
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

// Test: Save ISA bridge with A20 gate enabled and restore into a new peer.
// Expected: Restore replays A20 state to the new peer and preserves PCI regs.
#[test]
fn isa_restore_resynchronizes_external_a20_and_config_state() {
    let (mut source, _src_resets, src_a20) = make_isa_bridge();
    pci_write(&mut source, 0xa0, u32::MAX);
    write8(&mut source, 0x92, 2);
    let saved = source.save().unwrap();
    pal_async::local::block_on(source.reset());
    assert_eq!(read8(&mut source, 0x92), 0);
    assert_eq!(drain(&src_a20), [false]);
    let (mut restored, dst_resets, dst_a20) = make_isa_bridge();
    restored.restore(saved).unwrap();
    assert_eq!(read8(&mut restored, 0x92), 2);
    assert_eq!(drain(&dst_a20), [false]);
    assert!(drain(&src_a20).is_empty());
    assert_eq!(pci_read(&mut restored, 0xa0), 0x00ff001f);
    assert_eq!(dst_resets.load(Ordering::SeqCst), 0);
}
