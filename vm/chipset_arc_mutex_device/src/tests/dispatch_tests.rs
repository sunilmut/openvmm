// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

struct MovingDevice {
    region: Box<dyn ControlMmioIntercept>,
    bytes: [u8; 4],
    read_destination: Option<u64>,
    write_destination: Option<u64>,
    writes: Vec<(u64, Vec<u8>)>,
}

impl ChipsetDevice for MovingDevice {
    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        Some(self)
    }
}

impl MmioIntercept for MovingDevice {
    fn mmio_read(&mut self, _addr: u64, data: &mut [u8]) -> IoResult {
        data.copy_from_slice(&self.bytes[..data.len()]);
        if let Some(destination) = self.read_destination.take() {
            self.region.map(destination);
        }
        IoResult::Ok
    }

    fn mmio_write(&mut self, addr: u64, data: &[u8]) -> IoResult {
        self.writes.push((addr, data.to_vec()));
        self.bytes.copy_from_slice(data);
        if let Some(destination) = self.write_destination.take() {
            self.region.map(destination);
        }
        IoResult::Ok
    }
}

fn moving_device(
    chipset: &TestChipset,
    name: &'static str,
    base: u64,
    bytes: [u8; 4],
    read_destination: Option<u64>,
    write_destination: Option<u64>,
) -> std::sync::Arc<closeable_mutex::CloseableMutex<MovingDevice>> {
    chipset
        .device_builder(name)
        .add(|services| {
            let mut region = services.register_mmio().new_io_region(name, 4);
            region.map(base);
            MovingDevice {
                region,
                bytes,
                read_destination,
                write_destination,
                writes: Vec::new(),
            }
        })
        .unwrap()
}

// Test: Remap from both MMIO callbacks while a separate peer remains registered,
//       then release cloned ownership of the moving device.
// Expected: Dispatch releases its mapping lock before callbacks, obsolete
//       routes disappear, exact bytes and write addresses survive relocation,
//       the last owner controls accessibility, and peer routes stay independent.
#[test]
fn callback_remapping_releases_dispatch_lock_and_preserves_peer_ownership() {
    let chipset = TestChipset::default();
    let device = moving_device(
        &chipset,
        "moving",
        100,
        [0x81, 0, 0xff, 0x27],
        Some(200),
        Some(400),
    );
    let peer = moving_device(&chipset, "peer", 300, [0x5a, 0x17, 0, 0xe3], None, None);
    let remaining_owner = device.clone();
    drop(device);

    let mut bytes = [0xa7; 4];
    assert_eq!(chipset.mmio_read(103, &mut bytes), Some(()));
    assert_eq!(bytes, [0x81, 0, 0xff, 0x27]);
    for address in [100, 103, 199, 204] {
        let mut untouched = [0xa7; 4];
        assert_eq!(chipset.mmio_read(address, &mut untouched), None);
        assert_eq!(untouched, [0xa7; 4]);
        assert_eq!(chipset.mmio_write(address, &[9; 4]), None);
    }
    assert_eq!(chipset.mmio_write(203, &[0x42, 0xff, 0, 0x96]), Some(()));
    assert_eq!(
        remaining_owner.lock().writes,
        [(203, vec![0x42, 0xff, 0, 0x96])]
    );
    for address in [200, 203, 399, 404] {
        let mut untouched = [0xa7; 4];
        assert_eq!(chipset.mmio_read(address, &mut untouched), None);
        assert_eq!(untouched, [0xa7; 4]);
    }
    for address in [400, 403] {
        assert_eq!(chipset.mmio_read(address, &mut bytes), Some(()));
        assert_eq!(bytes, [0x42, 0xff, 0, 0x96]);
    }
    let mut short = [0xa7; 2];
    assert_eq!(chipset.mmio_read(400, &mut short), Some(()));
    assert_eq!(short, [0x42, 0xff]);
    assert_eq!(chipset.mmio_read(400, &mut []), Some(()));
    drop(remaining_owner);
    for address in [400, 403] {
        let mut untouched = [0xa7; 4];
        assert_eq!(chipset.mmio_read(address, &mut untouched), None);
        assert_eq!(untouched, [0xa7; 4]);
        assert_eq!(chipset.mmio_write(address, &[9; 4]), None);
    }

    for address in [300, 303] {
        assert_eq!(chipset.mmio_read(address, &mut bytes), Some(()));
        assert_eq!(bytes, [0x5a, 0x17, 0, 0xe3]);
    }
    assert!(peer.lock().writes.is_empty());
    assert_eq!(chipset.mmio_write(300, &[0xfe, 0, 0x31, 0x9c]), Some(()));
    assert_eq!(chipset.mmio_read(303, &mut bytes), Some(()));
    assert_eq!(bytes, [0xfe, 0, 0x31, 0x9c]);
    assert_eq!(peer.lock().writes, [(300, vec![0xfe, 0, 0x31, 0x9c])]);
}
