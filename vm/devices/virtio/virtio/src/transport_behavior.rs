// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Deferred MMIO/PCI transport ordering, BAR remap, and cfg window tests.

use super::*;
use chipset_device::io::deferred::DeferredToken;
use test_with_tracing::test;

async fn finish_io<F: Future>(device: &mut impl PollDevice, future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(poll_fn(|cx| {
            device.poll_device(cx);
            future.as_mut().poll(cx)
        }))
        .await
        .expect("transport did not complete deferred guest IO")
}

fn defer_write(dev: &mut impl MmioIntercept, addr: u64, data: &[u8]) -> DeferredToken {
    let IoResult::Defer(tok) = dev.mmio_write(addr, data) else {
        panic!("expected deferred write at {addr:#x}");
    };
    tok
}

fn defer_read(dev: &mut impl MmioIntercept, addr: u64, buf: &mut [u8]) -> DeferredToken {
    let IoResult::Defer(tok) = dev.mmio_read(addr, buf) else {
        panic!("expected deferred read at {addr:#x}");
    };
    tok
}

// Test: Queue reads and a reset behind a pending MMIO enable write.
// Expected: Pre-reset read sees DRIVER_OK, post-reset read returns NoResponse.
#[async_test]
async fn mmio_stalled_accesses_replay_in_guest_order(driver: DefaultDriver) {
    let mut transport =
        MmioTestTransport::new(Box::new(PartialFailTestDevice::new(1, 99)), &driver, 1).await;
    let dev = &mut transport.dev;
    let enable = defer_write(dev, 112, &VIRTIO_DRIVER_OK.to_le_bytes());
    let mut before = [0; 4];
    let read_before = defer_read(dev, 112, &mut before);
    let reset = defer_write(dev, 112, &0u32.to_le_bytes());
    let mut after = [0xff; 4];
    let read_after = defer_read(dev, 112, &mut after);
    let results = finish_io(dev, async {
        futures::join!(
            enable.write_future(),
            read_before.read_future(&mut before),
            reset.write_future(),
            read_after.read_future(&mut after)
        )
    })
    .await;
    results.0.unwrap();
    results.1.unwrap();
    results.2.unwrap();
    assert!(matches!(results.3, Err(IoError::NoResponse)));
    assert_ne!(u32::from_le_bytes(before) & VIRTIO_DRIVER_OK, 0);
    dev.mmio_read(112, &mut after).unwrap();
    assert_eq!(u32::from_le_bytes(after), 0);
    transport.teardown().await;
}

// Test: Queue reads and a reset behind a pending PCI BAR0 enable write.
// Expected: Pre-reset read sees DRIVER_OK and post-reset read replays with 0.
#[async_test]
async fn pci_stalled_accesses_replay_in_guest_order(driver: DefaultDriver) {
    let mut transport =
        PciTestTransport::new(Box::new(PartialFailTestDevice::new(1, 99)), &driver, 1).await;
    let dev = &mut transport.dev;
    let status = 0x10000000000 + 20;
    let enable = defer_write(dev, status, &[VIRTIO_DRIVER_OK as u8]);
    let mut before = [0];
    let read_before = defer_read(dev, status, &mut before);
    let reset = defer_write(dev, status, &[0]);
    let mut after = [0xff];
    let read_after = defer_read(dev, status, &mut after);
    let results = finish_io(dev, async {
        futures::join!(
            enable.write_future(),
            read_before.read_future(&mut before),
            reset.write_future(),
            read_after.read_future(&mut after)
        )
    })
    .await;
    results.0.unwrap();
    results.1.unwrap();
    results.2.unwrap();
    results.3.unwrap();
    assert_ne!(before[0] & VIRTIO_DRIVER_OK as u8, 0);
    assert_eq!(after, [0]);
    transport.teardown().await;
}

// Test: Remap PCI BAR0 while reads and writes are stalled behind enable.
// Expected: Stalled old-BAR accesses return InvalidRegister; new BAR works.
#[async_test]
async fn remapped_pci_bar_rejects_stalled_old_addresses(driver: DefaultDriver) {
    let mut transport =
        PciTestTransport::new(Box::new(PartialFailTestDevice::new(1, 99)), &driver, 1).await;
    let dev = &mut transport.dev;
    let old = 0x10000000000;
    let enable = defer_write(dev, old + 20, &[VIRTIO_DRIVER_OK as u8]);
    let mut bytes = [0];
    let read = defer_read(dev, old + 20, &mut bytes);
    let write = defer_write(dev, old + 22, &0u16.to_le_bytes());
    for (offset, value) in [(0x04, 0), (0x10, 0x100000), (0x04, 2)] {
        dev.pci_cfg_write(offset, ByteEnabledDwordWrite::with_all_bytes_enabled(value))
            .unwrap();
    }
    let results = finish_io(dev, async {
        futures::join!(
            enable.write_future(),
            read.read_future(&mut bytes),
            write.write_future()
        )
    })
    .await;
    results.0.unwrap();
    assert!(matches!(results.1, Err(IoError::InvalidRegister)));
    assert!(matches!(results.2, Err(IoError::InvalidRegister)));
    dev.mmio_read(old + 0x100000 + 20, &mut bytes).unwrap();
    assert_ne!(bytes[0] & VIRTIO_DRIVER_OK as u8, 0);
    transport.teardown().await;
}

fn select_cfg_window(device: &mut VirtioPciDevice, cap: u16, bar: u32, offset: u32, length: u32) {
    for (field, value) in [(4, bar), (8, offset), (12, length)] {
        device
            .pci_cfg_write(
                cap + field,
                ByteEnabledDwordWrite::with_all_bytes_enabled(value),
            )
            .unwrap();
    }
}

fn read_cfg_data(device: &mut VirtioPciDevice, cap: u16) -> u32 {
    let mut actual = 0;
    device
        .pci_cfg_read(
            cap + 16,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut actual),
        )
        .unwrap();
    actual
}

// Test: Access MSI-X table bytes via the PCI configuration window.
// Expected: Sub-dword writes preserve neighbors and reads left-align bytes.
#[async_test]
async fn pci_config_window_preserves_neighboring_msix_bytes(driver: DefaultDriver) {
    let memory = VirtioTestMemoryAccess::new();
    let mut fixture = VirtioPciTestDevice::new(&driver, 1, &memory, None);
    let device = &mut fixture.pci_device;
    let cap = find_pci_cfg_cap_offset(device);
    for (offset, length, value, expected) in [
        (8, 4, 0x11223344, 0x11223344),
        (9, 1, 0xab, 0x1122ab44),
        (10, 2, 0xcdef, 0xcdefab44),
    ] {
        select_cfg_window(device, cap, 2, offset, length);
        device
            .pci_cfg_write(
                cap + 16,
                ByteEnabledDwordWrite::with_all_bytes_enabled(value),
            )
            .unwrap();
        assert_eq!(read_cfg_data(device, cap), value);
        select_cfg_window(device, cap, 2, 8, 4);
        assert_eq!(read_cfg_data(device, cap), expected);
    }
    fixture.pci_device.teardown().await;
}
