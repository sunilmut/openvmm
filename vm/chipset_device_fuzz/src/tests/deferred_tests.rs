// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

// Test: Dispatch PCI reads/writes through registered and absent BDFs with
//       successful and failed devices.
// Expected: Full byte enables and exact offsets/values reach the device;
//       reads retain full DWORDs or become zero on error, absent routes untouched.
#[test]
fn pci_dispatch_preserves_full_dwords_and_zeroes_failed_reads() {
    for fail in [false, true] {
        let (chipset, accesses) = chipset(fail);
        let mut data = [0xa5; 4];
        assert_eq!(chipset.pci_read((2, 3, 1), 0xffc, &mut data), Some(()));
        assert_eq!(
            data,
            if fail {
                [0; 4]
            } else {
                [0x11, 0x22, 0x33, 0x44]
            }
        );
        assert_eq!(
            chipset.exec_action(ChipsetAction::PciWrite {
                bdf: (2, 3, 1),
                offset: 0x44,
                val: 0x89abcdef
            }),
            Some(())
        );
        assert_eq!(
            *accesses.lock(),
            [
                Access::PciRead(0xffc, 0xf),
                Access::PciWrite(0x44, 0x89abcdef, 0xf)
            ]
        );
        data.fill(0xa5);
        assert_eq!(chipset.pci_read((2, 3, 2), 0, &mut data), None);
        assert_eq!(chipset.pci_write((2, 3, 2), 0, 0), None);
        assert_eq!(data, [0xa5; 4]);
    }
}

// Test: Complete deferred MMIO/PIO reads and all writes after one poll and
//       exactly at the configured budget.
// Expected: No premature timeout, full distinct bytes or open-bus errors,
//       exactly the requested polls and one dispatch for every operation.
#[test]
fn deferred_io_completes_at_poll_budget_and_preserves_read_results() {
    for delay in [1, 4] {
        for fail in [false, true] {
            let (chipset, accesses) = configured_chipset(fail, Some(delay), 4);
            let mut mmio = [0; 4];
            assert_eq!(chipset.mmio_read(0x1000, &mut mmio), Some(()));
            assert_eq!(
                mmio,
                if fail {
                    [0xff; 4]
                } else {
                    [0xa0, 0xb1, 0xc2, 0xd3]
                }
            );
            let mut pio = [0; 2];
            assert_eq!(chipset.pio_read(0x200, &mut pio), Some(()));
            assert_eq!(pio, if fail { [0xff; 2] } else { [0x91, 0x82] });
            assert_eq!(chipset.mmio_write(0x1002, &[1, 2]), Some(()));
            assert_eq!(chipset.pio_write(0x202, &[3, 4]), Some(()));
            assert_eq!(chipset.pci_write((2, 3, 1), 0x20, 0x12345678), Some(()));
            let operations: Vec<_> = accesses
                .lock()
                .iter()
                .filter(|access| !matches!(access, Access::Poll))
                .cloned()
                .collect();
            assert_eq!(
                operations,
                [
                    Access::MmioRead(0x1000, 4),
                    Access::PioRead(0x200, 2),
                    Access::MmioWrite(0x1002, vec![1, 2]),
                    Access::PioWrite(0x202, vec![3, 4]),
                    Access::PciWrite(0x20, 0x12345678, 0xf)
                ]
            );
            let expected: Vec<_> = operations
                .into_iter()
                .flat_map(|operation| {
                    std::iter::once(operation).chain(std::iter::repeat_n(Access::Poll, delay))
                })
                .collect();
            assert_eq!(*accesses.lock(), expected);
        }
    }
}

// Test: Complete a deferred PCI read with a nonzero device-provided DWORD.
// Expected: Receive deferred bytes, not the untouched synchronous scratch value.
// IGNORED: The existing deferred PCI read path copies completed bytes to the
//       caller, then overwrites them with its zero synchronous scratch DWORD.
//       This RAM-only regression still fails on the synchronized main snapshot.
#[test]
#[ignore = "known product bug: deferred PCI read payload is overwritten by synchronous scratch value"]
fn known_bug_deferred_pci_read_preserves_completed_device_payload() {
    let (chipset, _) = configured_chipset(false, Some(2), 4);
    let mut data = [0xa5; 4];
    assert_eq!(chipset.pci_read((2, 3, 1), 0x40, &mut data), Some(()));
    assert_eq!(data, [0x11, 0x22, 0x33, 0x44]);
}

// Test: Dispatch deferred reads/writes with no polling allowed and with a
//       two-poll budget insufficient for a three-poll RAM-only completion.
// Expected: The documented bounded failure occurs with exactly zero/two polls,
//       without redispatching the request or silently reporting completion.
#[test]
fn deferred_operations_enforce_zero_and_exhausted_poll_budgets() {
    for budget in [0, 2] {
        for read in [true, false] {
            let (chipset, accesses) = configured_chipset(false, Some(3), budget);
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                chipset.exec_action(if read {
                    ChipsetAction::MmioRead {
                        addr: 0x1000,
                        len: 4,
                    }
                } else {
                    ChipsetAction::PortIoWrite {
                        addr: 0x200,
                        val: vec![0x18, 0x27, 0x36, 0x45],
                    }
                })
            }))
            .expect_err("a deferred operation must not outlive its polling budget");
            let message = panic
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| panic.downcast_ref::<&str>().copied())
                .unwrap();
            let operation = if read { "read" } else { "write" };
            assert_eq!(
                message,
                if budget == 0 {
                    format!(
                        "Device operation returned a deferred {operation}. Call FuzzChipset::new and set a non-zero max_poll_count to poll async operations."
                    )
                } else {
                    format!(
                        "Device operation returned a deferred {operation} that didn't complete after {budget} polls"
                    )
                }
            );
            let expected: Vec<_> = std::iter::once(if read {
                Access::MmioRead(0x1000, 4)
            } else {
                Access::PioWrite(0x200, vec![0x18, 0x27, 0x36, 0x45])
            })
            .chain(std::iter::repeat_n(Access::Poll, budget))
            .collect();
            assert_eq!(*accesses.lock(), expected);
        }
    }
}
