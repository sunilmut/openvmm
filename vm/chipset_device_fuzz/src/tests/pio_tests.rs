// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

struct PortWindowDevice {
    accesses: Arc<Mutex<Vec<Access>>>,
}

impl ChipsetDevice for PortWindowDevice {
    fn supports_pio(&mut self) -> Option<&mut dyn PortIoIntercept> {
        Some(self)
    }
}

impl PortIoIntercept for PortWindowDevice {
    fn io_read(&mut self, addr: u16, data: &mut [u8]) -> IoResult {
        self.accesses.lock().push(Access::PioRead(addr, data.len()));
        data.copy_from_slice(&[0x19, 0x28, 0x37, 0x46][..data.len()]);
        IoResult::Ok
    }

    fn io_write(&mut self, addr: u16, data: &[u8]) -> IoResult {
        self.accesses
            .lock()
            .push(Access::PioWrite(addr, data.to_vec()));
        IoResult::Ok
    }
}

// Test: Remap one PIO window onto a peer, then recover and unmap it, generating
//       operations after each change with only caller-owned RAM fixtures.
// Expected: Failed overlap retires the old window without stealing the peer;
//       generation sees only live routes and dispatch preserves full payloads.
#[test]
fn dynamic_pio_overlap_and_unmap_preserve_peer_routes_and_generation() {
    let mut chipset = FuzzChipset::new(4);
    let mut regions = Vec::new();
    let mut logs = Vec::new();
    for name in ["moving-device", "peer-device"] {
        let accesses = Arc::new(Mutex::new(Vec::new()));
        let device = chipset
            .device_builder(name)
            .add(|services| {
                regions.push(services.register_pio().new_io_region(name, 4));
                PortWindowDevice {
                    accesses: accesses.clone(),
                }
            })
            .unwrap();
        drop(device);
        logs.push(accesses);
    }
    let mut peer = regions.pop().unwrap();
    let mut moving = regions.pop().unwrap();
    moving.map(0x400);
    peer.map(0x500);
    assert_eq!(
        chipset.exec_action(ChipsetAction::PortIoWrite {
            addr: 0x403,
            val: vec![0x80, 0xff, 0x12],
        }),
        Some(())
    );
    assert_eq!(
        *logs[0].lock(),
        [Access::PioWrite(0x403, vec![0x80, 0xff, 0x12])]
    );
    moving.map(0x502);
    let mut bytes = [0x5a; 4];
    assert_eq!(chipset.pio_read(0x400, &mut bytes), None);
    assert_eq!(bytes, [0x5a; 4]);
    assert_eq!(chipset.pio_read(0x500, &mut bytes), Some(()));
    assert_eq!(bytes, [0x19, 0x28, 0x37, 0x46]);
    assert_eq!(*logs[1].lock(), [Access::PioRead(0x500, 4)]);

    for mapped in [true, false] {
        if mapped {
            moving.map(0x600);
        } else {
            moving.unmap();
        }
        let mut seen_routes = 0;
        for seed in 0..=u8::MAX {
            let input = [seed; 64];
            let Ok(action) =
                chipset.get_arbitrary_action(&mut arbitrary::Unstructured::new(&input))
            else {
                continue;
            };
            let (addr, expected) = match &action {
                ChipsetAction::PortIoRead { addr, len } => (*addr, Access::PioRead(*addr, *len)),
                ChipsetAction::PortIoWrite { addr, val } => {
                    (*addr, Access::PioWrite(*addr, val.clone()))
                }
                other => panic!("PIO-only device generated {other:?}"),
            };
            let owner = if (0x500..=0x503).contains(&addr) {
                seen_routes |= 1;
                1
            } else {
                assert!(mapped && (0x600..=0x603).contains(&addr));
                seen_routes |= 2;
                0
            };
            for log in &logs {
                log.lock().clear();
            }
            assert_eq!(chipset.exec_action(action), Some(()));
            assert_eq!(*logs[owner].lock(), [expected]);
            assert!(logs[1 - owner].lock().is_empty());
        }
        assert_eq!(seen_routes, if mapped { 3 } else { 1 });
    }
    bytes.fill(0x5a);
    assert_eq!(chipset.pio_read(0x600, &mut bytes), None);
    assert_eq!(bytes, [0x5a; 4]);
    assert_eq!(
        chipset.exec_action(ChipsetAction::PortIoWrite {
            addr: 0x503,
            val: vec![0x18, 0x27, 0x36, 0x45],
        }),
        Some(())
    );
    assert!(logs[0].lock().is_empty());
    assert_eq!(
        logs[1].lock().last(),
        Some(&Access::PioWrite(0x503, vec![0x18, 0x27, 0x36, 0x45]))
    );
}
