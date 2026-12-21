// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for ArcMutex chipset device registration and MMIO dispatch.

use crate::services::MmioInterceptServices;
use crate::test_chipset::TestChipset;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoResult;
use chipset_device::mmio::ControlMmioIntercept;
use chipset_device::mmio::MmioIntercept;
use chipset_device::mmio::RegisterMmioIntercept;
use std::error::Error;
use std::ops::RangeInclusive;

mod async_tests;
mod builder_tests;
mod dispatch_tests;

struct Device {
    region: Option<Box<dyn ControlMmioIntercept>>,
    supported: bool,
    data: [u8; 4],
    writes: Vec<(u64, Vec<u8>)>,
}

impl Device {
    fn new(region: Option<Box<dyn ControlMmioIntercept>>, supported: bool) -> Self {
        Self {
            region,
            supported,
            data: [1, 2, 3, 4],
            writes: Vec::new(),
        }
    }
}

impl ChipsetDevice for Device {
    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        self.supported.then_some(self)
    }
}

impl MmioIntercept for Device {
    fn mmio_read(&mut self, addr: u64, data: &mut [u8]) -> IoResult {
        if addr == 12 {
            return IoResult::Err(chipset_device::io::IoError::InvalidRegister);
        }
        data.copy_from_slice(&self.data[..data.len()]);
        IoResult::Ok
    }
    fn mmio_write(&mut self, addr: u64, data: &[u8]) -> IoResult {
        self.writes.push((addr, data.to_vec()));
        if addr == 12 {
            return IoResult::Err(chipset_device::io::IoError::InvalidRegister);
        }
        self.data.copy_from_slice(data);
        IoResult::Ok
    }
    fn get_static_regions(&mut self) -> &[(&str, RangeInclusive<u64>)] {
        &[("static", 10..=13)]
    }
}

fn assert_unmapped(chipset: &TestChipset, addresses: &[u64]) {
    for &address in addresses {
        let mut untouched = [0xa7; 4];
        assert_eq!(chipset.mmio_read(address, &mut untouched), None);
        assert_eq!(untouched, [0xa7; 4]);
        assert_eq!(chipset.mmio_write(address, &[9; 4]), None);
    }
}

// Test: Read static MMIO endpoints and adjacent unmapped addresses, then drop.
// Expected: Inclusive endpoints return exact data, neighbors stay unmapped,
// and dropping the device removes its static region.
#[test]
fn mmio_static_ranges_route_inclusive_endpoints_and_drop_cleanly() {
    let chipset = TestChipset::default();
    let device = chipset
        .device_builder("static-regs")
        .add(|_| Device::new(None, true))
        .unwrap();
    for address in [10, 13] {
        let mut data = [0; 4];
        assert_eq!(chipset.mmio_read(address, &mut data), Some(()));
        assert_eq!(data, [1, 2, 3, 4]);
    }
    assert_unmapped(&chipset, &[9, 14]);
    drop(device);
    assert_unmapped(&chipset, &[10, 13]);
}

fn add_dynamic_device(
    chipset: &TestChipset,
    name: &'static str,
    region_name: &'static str,
    initial_base: Option<u64>,
) -> std::sync::Arc<closeable_mutex::CloseableMutex<Device>> {
    chipset
        .device_builder(name)
        .add(|services| {
            let mut region = services.register_mmio().new_io_region(region_name, 4);
            if let Some(base) = initial_base {
                region.map(base);
            }
            Device::new(Some(region), true)
        })
        .unwrap()
}

// Test: Map, inspect offsets, write, remap, and unmap a dynamic MMIO region.
// Expected: Offset queries stay accurate, writes reach the device, remapping
// clears the old route, and unmapping removes dispatch completely.
#[test]
fn mmio_dynamic_region_remap_and_unmap_clear_stale_routes() {
    let chipset = TestChipset::default();
    let device = add_dynamic_device(&chipset, "registers", "dynamic", None);
    {
        let mut dev = device.lock();
        let r = dev.region.as_mut().unwrap();
        assert_eq!((r.region_name(), r.len(), r.addr()), ("dynamic", 4, None));
        assert_eq!(r.offset_of(100), None);
        r.map(100);
        assert_eq!(
            (r.addr(), r.offset_of(99), r.offset_of(100)),
            (Some(100), None, Some(0))
        );
        assert_eq!((r.offset_of(103), r.offset_of(104)), (Some(3), None));
    }
    assert_eq!(chipset.mmio_write(103, &[0x91; 4]), Some(()));
    assert_eq!(device.lock().writes, [(103, vec![0x91; 4])]);
    device.lock().region.as_mut().unwrap().map(200);
    assert_unmapped(&chipset, &[100]);
    let mut readback = [0; 4];
    assert_eq!(chipset.mmio_read(203, &mut readback), Some(()));
    assert_eq!(readback, [0x91; 4]);
    device.lock().region.as_mut().unwrap().unmap();
    assert_unmapped(&chipset, &[200]);
}

// Test: Dispatch device-reported MMIO failures through a registered range.
// Expected: Read errors yield 0xff bytes; write errors leave registers intact
// so later valid accesses still succeed.
#[test]
fn mmio_failures_return_open_bus_bytes_and_preserve_registers() {
    let chipset = TestChipset::default();
    let device = chipset
        .device_builder("failing-register")
        .add(|_| Device::new(None, true))
        .unwrap();
    let mut readback = [0xa7; 4];
    assert_eq!(chipset.mmio_read(12, &mut readback), Some(()));
    assert_eq!(readback, [0xff; 4]);
    assert_eq!(chipset.mmio_write(12, &[0x91; 4]), Some(()));
    assert_eq!(device.lock().writes, [(12, vec![0x91; 4])]);
    assert_eq!(chipset.mmio_read(10, &mut readback), Some(()));
    assert_eq!(readback, [1, 2, 3, 4]);
}

// Test: Build a device that requests MMIO without overriding supports_mmio.
// Expected: Builder fails with device name and mismatch error without attach.
#[test]
fn builder_rejects_unadvertised_mmio_support() {
    let chipset = TestChipset::default();
    let result = chipset.device_builder("missing-mmio").add(|services| {
        Device::new(
            Some(services.register_mmio().new_io_region("unused", 4)),
            false,
        )
    });
    let error = result.err().expect("unsupported MMIO was accepted");
    assert_eq!(error.to_string(), "could not initialize missing-mmio");
    let source = error.source().unwrap().to_string();
    assert!(
        source.contains("without overriding supports_mmio"),
        "{source}"
    );
    assert_unmapped(&chipset, &[10]);
}

// Test: Return a constructor error from try_add.
// Expected: Builder reports device name, preserves source error, and does not
// attach any static routes.
#[test]
fn builder_retains_constructor_error_source() {
    let chipset = TestChipset::default();
    let result = chipset
        .device_builder::<Device>("constructor")
        .try_add(|_| Err(std::io::Error::other("fixture construction failed")));
    let error = result.err().expect("failed constructor was accepted");
    assert_eq!(error.to_string(), "could not initialize constructor");
    assert_eq!(
        error.source().unwrap().source().unwrap().to_string(),
        "fixture construction failed"
    );
    assert_unmapped(&chipset, &[10]);
}
