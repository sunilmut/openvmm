// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional I/O APIC MMIO register window, routing, EOI, and restore tests.

use super::*;
use crate::ioapic::IOAPIC_DEVICE_MMIO_REGION_BASE_ADDRESS as BASE;
use chipset_device::ChipsetDevice;
use chipset_device::interrupt::HandleEoi;
use chipset_device::interrupt::LineInterruptTarget;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::mmio::MmioIntercept;
use chipset_resources::ioapic::IoApicRouting;
use futures::executor::block_on;
use parking_lot::Mutex;
use std::sync::Arc;
use test_with_tracing::test;
use vmcore::device_state::ChangeDeviceState;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveRestore;

const ENTRY_COUNT: u8 = 2;
const IRQ: u8 = 1;

#[derive(Clone, Default)]
struct RecordingRouting {
    assertions: Arc<Mutex<Vec<u8>>>,
    routes: Arc<Mutex<Vec<RouteCall>>>,
}

#[derive(Debug, PartialEq, Eq)]
struct RouteCall {
    irq: u8,
    request: Option<(u64, u32)>,
}

impl IoApicRouting for RecordingRouting {
    fn assert(&self, irq: u8) {
        self.assertions.lock().push(irq);
    }

    fn set_route(&self, irq: u8, request: Option<(u64, u32)>) {
        self.routes.lock().push(RouteCall { irq, request });
    }
}

fn device() -> (IoApicDevice, RecordingRouting) {
    let routing = RecordingRouting::default();
    (
        IoApicDevice::new(ENTRY_COUNT, Box::new(routing.clone())),
        routing,
    )
}

fn mmio_set(device: &mut IoApicDevice, index: u8, value: u32) {
    device.mmio_write(BASE, &[index]).unwrap();
    device
        .supports_mmio()
        .unwrap()
        .mmio_write(BASE + 0x10, &value.to_le_bytes())
        .unwrap();
}

fn mmio_get(device: &mut IoApicDevice, index: u8) -> u32 {
    device.mmio_write(BASE, &[index]).unwrap();
    let mut value = [0; 4];
    device.mmio_read(BASE + 0x10, &mut value).unwrap();
    u32::from_le_bytes(value)
}

fn route(irq: u8, request: Option<(u64, u32)>) -> RouteCall {
    RouteCall { irq, request }
}

fn assert_bad_mmio_accesses(dev: &mut IoApicDevice) {
    dev.mmio_write(BASE, &[0]).unwrap();
    for size in [0, 1, 2, 8] {
        let data = vec![0xff; size];
        assert!(matches!(
            dev.mmio_write(BASE + 0x10, &data),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
        assert_eq!(mmio_get(dev, 0), 0x07000000);
    }
    assert!(matches!(
        dev.mmio_read(BASE + 4, &mut [0; 4]),
        IoResult::Err(IoError::InvalidRegister)
    ));
    assert!(matches!(
        dev.mmio_write(BASE + 4, &[0; 4]),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

// Test: Read/write I/O APIC ID, version, arb, invalid, and absent registers.
// Expected: Read-only values stay fixed; bad DATA sizes and offsets error.
#[test]
fn mmio_register_window_preserves_read_only_values_and_rejects_bad_writes() {
    let (mut dev, _) = device();
    assert_eq!(mmio_get(&mut dev, 1), 0x00010011);
    mmio_set(&mut dev, 0, 0x07000000);
    assert_eq!(mmio_get(&mut dev, 0), 0x07000000);
    for (idx, exp) in [(1, 0x00010011), (2, 0), (3, u32::MAX), (0x14, 0)] {
        mmio_set(&mut dev, idx, u32::MAX);
        assert_eq!(mmio_get(&mut dev, idx), exp);
    }
    dev.mmio_write(BASE, &[1]).unwrap();
    for size in [1, 2, 4] {
        let mut bytes = vec![0xa5; size];
        dev.mmio_read(BASE + 0x10, &mut bytes).unwrap();
        assert_eq!(bytes, 0x00010011u32.to_le_bytes()[..size]);
    }
    assert_bad_mmio_accesses(&mut dev);
    let mut index = [0xff];
    dev.mmio_read(BASE, &mut index).unwrap();
    assert_eq!(index, [0]);
    assert_eq!(dev.get_static_regions(), &[("mmio", BASE..=BASE + 0x1f)]);
}

fn assert_level_eoi_cycle(dev: &mut IoApicDevice, routing: &RecordingRouting) {
    dev.supports_line_interrupt_target()
        .unwrap()
        .set_irq(1, true);
    dev.set_irq(1, true);
    assert_eq!(*routing.assertions.lock(), [IRQ]);
    assert_ne!(mmio_get(dev, 0x12) & 0x4000, 0);
    dev.supports_handle_eoi().unwrap().handle_eoi(0x31);
    assert_eq!(*routing.assertions.lock(), [IRQ]);
    dev.handle_eoi(0x30);
    assert_eq!(*routing.assertions.lock(), [IRQ, IRQ]);
    dev.set_irq(1, false);
    dev.handle_eoi(0x30);
    assert_eq!(*routing.assertions.lock(), [IRQ, IRQ]);
    assert_eq!(mmio_get(dev, 0x12) & 0x4000, 0);
}

// Test: Program a level-triggered route via MMIO, assert, EOI, mask, reset.
// Expected: Destination/vector route, EOI reasserts live level, reset masks.
#[test]
fn mmio_redirection_programming_controls_routing_eoi_and_reset() {
    let (mut dev, routing) = device();
    mmio_set(&mut dev, 0x13, 0x07000000);
    mmio_set(&mut dev, 0x12, 0x8030);
    assert_eq!(mmio_get(&mut dev, 0x13), 0x07000000);
    assert_eq!(mmio_get(&mut dev, 0x12), 0x8030);
    let msi = Some((0xfee07000, 0xc030));
    assert_eq!(*routing.routes.lock(), [route(IRQ, msi)]);
    assert_level_eoi_cycle(&mut dev, &routing);
    mmio_set(&mut dev, 0x12, 0x18030);
    assert_eq!(routing.routes.lock()[1], route(IRQ, None));
    block_on(dev.reset());
    assert_eq!(mmio_get(&mut dev, 0), 0);
    assert_eq!(mmio_get(&mut dev, 0x12) & 0x100ff, 0x10000);
    assert_eq!(dev.valid_lines(), &[0..=1]);
    let expected = [route(0, None), route(1, None)];
    assert_eq!(&routing.routes.lock()[2..], &expected);
}

// Test: Restore a checkpoint missing a redirection entry over a live route.
// Expected: Restore fails and preserves existing route and routing callbacks.
#[test]
fn wrong_entry_count_checkpoint_preserves_the_active_mmio_route() {
    let (mut dev, routing) = device();
    mmio_set(&mut dev, 0x13, 0x07000000);
    mmio_set(&mut dev, 0x12, 0x30);
    let calls = routing.routes.lock().len();
    let mut wrong_count = IoApicDevice::new(ENTRY_COUNT - 1, Box::new(RecordingRouting::default()));
    let saved = wrong_count.save().unwrap();
    let err = dev.restore(saved).unwrap_err();
    assert!(
        matches!(err, RestoreError::Other(ref e) if e.to_string().contains("wrong number of redirection entries"))
    );
    assert_eq!(
        (mmio_get(&mut dev, 0x13), mmio_get(&mut dev, 0x12)),
        (0x07000000, 0x30)
    );
    assert_eq!(routing.routes.lock().len(), calls);
    dev.set_irq(1, true);
    assert_eq!(*routing.assertions.lock(), [IRQ]);
}

// IGNORED: Oversized DATA-window reads panic in the register-copy impl.
//       Keep this regression ignored until its separately owned fix lands.
//
// Test: Read eight bytes from the guest-visible I/O APIC DATA window.
// Expected: Guest access returns data or a typed error without panicking.
#[test]
#[ignore = "known product bug: MMIO reads larger than four bytes panic when copying the register"]
fn known_bug_eight_byte_mmio_read_does_not_panic() {
    let (mut dev, _) = device();
    dev.mmio_write(BASE, &[1]).unwrap();
    let _ = dev.mmio_read(BASE + 0x10, &mut [0; 8]);
}
