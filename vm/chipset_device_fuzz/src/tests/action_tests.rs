// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

// Test: Generate and execute actions from bounded deterministic entropy with
//       every transport registered.
// Expected: All kinds use supported routes/widths and aligned PCI offsets;
//       input payloads and each complete operation reach the device once.
#[test]
fn generated_actions_respect_registered_routes_widths_and_payload_entropy() {
    let (chipset, accesses) = chipset(false);
    let mut seen = 0;
    for seed in 0..=u8::MAX {
        let input = [seed; 64];
        let action = chipset
            .get_arbitrary_action(&mut arbitrary::Unstructured::new(&input))
            .unwrap();
        let kind = match &action {
            ChipsetAction::MmioRead { addr, len } => {
                assert!((0x1000..=0x100f).contains(addr));
                assert!([1, 2, 4, 8].contains(len));
                0
            }
            ChipsetAction::MmioWrite { addr, val } => {
                assert!((0x1000..=0x100f).contains(addr));
                assert!([1, 2, 4, 8].contains(&val.len()));
                assert!(val.iter().all(|byte| *byte == seed));
                1
            }
            ChipsetAction::PortIoRead { addr, len } => {
                assert!((0x200..=0x207).contains(addr));
                assert!([1, 2, 4].contains(len));
                2
            }
            ChipsetAction::PortIoWrite { addr, val } => {
                assert!((0x200..=0x207).contains(addr));
                assert!([1, 2, 4].contains(&val.len()));
                assert!(val.iter().all(|byte| *byte == seed));
                3
            }
            ChipsetAction::PciRead { bdf, offset } => {
                assert_eq!(*bdf, (2, 3, 1));
                assert_eq!(offset & 3, 0);
                assert!(*offset <= 0xffc);
                4
            }
            ChipsetAction::PciWrite { bdf, offset, val } => {
                assert_eq!(*bdf, (2, 3, 1));
                assert_eq!(offset & 3, 0);
                assert!(*offset <= 0xffc);
                assert_eq!(*val, u32::from_ne_bytes([seed; 4]));
                5
            }
            ChipsetAction::Poll { index } => {
                assert_eq!(*index, 0);
                6
            }
        };
        seen |= 1 << kind;
        let expected = match &action {
            ChipsetAction::MmioRead { addr, len } => Access::MmioRead(*addr, *len),
            ChipsetAction::MmioWrite { addr, val } => Access::MmioWrite(*addr, val.clone()),
            ChipsetAction::PortIoRead { addr, len } => Access::PioRead(*addr, *len),
            ChipsetAction::PortIoWrite { addr, val } => Access::PioWrite(*addr, val.clone()),
            ChipsetAction::PciRead { offset, .. } => Access::PciRead(*offset, 0xf),
            ChipsetAction::PciWrite { offset, val, .. } => Access::PciWrite(*offset, *val, 0xf),
            ChipsetAction::Poll { .. } => Access::Poll,
        };
        accesses.lock().clear();
        assert_eq!(chipset.exec_action(action), Some(()));
        assert_eq!(*accesses.lock(), [expected]);
    }
    assert_eq!(seen, 0x7f, "all transport kinds must be generated");
}

struct PciPollDevice(RecordingDevice);

impl ChipsetDevice for PciPollDevice {
    fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
        Some(&mut self.0)
    }

    fn supports_poll_device(&mut self) -> Option<&mut dyn PollDevice> {
        Some(&mut self.0)
    }
}

// Test: Generate PCI/poll operations for two RAM-only devices with distinct
//       overridden BDFs after dropping both caller handles.
// Expected: Both devices remain alive and reachable for every operation kind;
//       exact offsets/values/enables reach only the selected device.
#[test]
fn generated_pci_and_poll_actions_select_the_owned_device_without_touching_peers() {
    let mut chipset = FuzzChipset::new(4);
    let mut logs = Vec::new();
    for function in [1, 2] {
        let accesses = Arc::new(Mutex::new(Vec::new()));
        let device = chipset
            .device_builder("pci-poll-device")
            .with_pci_addr(2, 3, function)
            .add(|_| {
                PciPollDevice(RecordingDevice {
                    accesses: accesses.clone(),
                    fail: false,
                    defer_polls: None,
                    remaining: 0,
                    pending: None,
                })
            })
            .unwrap();
        drop(device);
        logs.push(accesses);
    }
    let mut seen = 0;
    for seed in 0..=u8::MAX {
        let input = [seed; 64];
        let Ok(action) = chipset.get_arbitrary_action(&mut arbitrary::Unstructured::new(&input))
        else {
            continue;
        };
        let (owner, kind, expected) = match &action {
            ChipsetAction::PciRead { bdf, offset } => {
                assert_eq!((bdf.0, bdf.1), (2, 3));
                assert!([1, 2].contains(&bdf.2));
                ((bdf.2 - 1) as usize, 0, Access::PciRead(*offset, 0xf))
            }
            ChipsetAction::PciWrite { bdf, offset, val } => {
                assert_eq!((bdf.0, bdf.1), (2, 3));
                assert!([1, 2].contains(&bdf.2));
                (
                    (bdf.2 - 1) as usize,
                    1,
                    Access::PciWrite(*offset, *val, 0xf),
                )
            }
            ChipsetAction::Poll { index } => {
                assert!(*index < 2);
                (*index, 2, Access::Poll)
            }
            other => panic!("PCI/poll-only device generated {other:?}"),
        };
        seen |= 1 << (owner * 3 + kind);
        for log in &logs {
            log.lock().clear();
        }
        assert_eq!(chipset.exec_action(action), Some(()));
        assert_eq!(*logs[owner].lock(), [expected]);
        assert!(logs[1 - owner].lock().is_empty());
    }
    assert_eq!(
        seen, 0x3f,
        "each device must receive PCI reads/writes and polls"
    );
}

// Test: Ask an empty chipset for actions using each deterministic selector.
// Expected: Missing choices fail instead of fabricating an unmapped address,
//       missing PCI device, or invalid poll index.
#[test]
fn empty_chipset_cannot_generate_an_unregistered_action() {
    let chipset = FuzzChipset::default();
    for seed in 0..=u8::MAX {
        let input = [seed; 64];
        assert!(
            chipset
                .get_arbitrary_action(&mut arbitrary::Unstructured::new(&input))
                .is_err()
        );
    }
}

// Test: Map, move, and unmap a dynamic MMIO window while accessing both routes.
// Expected: Only the current window dispatches exact addresses/data once;
//       retired windows are unclaimed and preserve read buffers.
#[test]
fn dynamic_mmio_remapping_retires_old_routes_and_preserves_device_payloads() {
    let mut chipset = FuzzChipset::new(4);
    let accesses = Arc::new(Mutex::new(Vec::new()));
    let mut region = None;
    let device = chipset
        .device_builder("remapping-device")
        .add(|services| {
            region = Some(services.register_mmio().new_io_region("moving-window", 16));
            RecordingDevice {
                accesses: accesses.clone(),
                fail: false,
                defer_polls: None,
                remaining: 0,
                pending: None,
            }
        })
        .unwrap();
    drop(device);
    let mut region = region.unwrap();
    region.map(0x6000);
    let mut byte = [0x5a];
    assert_eq!(chipset.mmio_read(0x600f, &mut byte), Some(()));
    assert_eq!(byte, [0xa0]);
    region.map(0x7000);
    byte.fill(0x5a);
    assert_eq!(chipset.mmio_read(0x600f, &mut byte), None);
    assert_eq!(byte, [0x5a]);
    assert_eq!(chipset.mmio_write(0x7003, &[0x81, 0xff]), Some(()));
    region.unmap();
    assert_eq!(chipset.mmio_read(0x700f, &mut byte), None);
    assert_eq!(byte, [0x5a]);
    assert_eq!(chipset.mmio_write(0x7003, &[0]), None);
    assert_eq!(
        *accesses.lock(),
        [
            Access::MmioRead(0x600f, 1),
            Access::MmioWrite(0x7003, vec![0x81, 0xff])
        ]
    );
}
