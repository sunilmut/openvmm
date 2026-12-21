// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional PIT device port I/O, timer poll, gate, and checkpoint tests.

use super::NANOS_PER_TICK;
use super::PitDevice;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::pio::PortIoIntercept;
use chipset_device::poll_device::PollDevice;
use pal_async::DefaultDriver;
use pal_async::async_test;
use parking_lot::Mutex;
use std::sync::Arc;
use std::task::Context;
use std::task::Waker;
use vmcore::device_state::ChangeDeviceState;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::line_interrupt::LineSetTarget;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveRestore;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;

#[derive(Default)]
struct RecordingTarget(Mutex<Vec<bool>>);

impl LineSetTarget for RecordingTarget {
    fn set_irq(&self, _vector: u32, high: bool) {
        self.0.lock().push(high);
    }
}

async fn new_pit(driver: &DefaultDriver) -> (VmTimeKeeper, PitDevice, Arc<RecordingTarget>) {
    let time = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
    let source = time.builder().build(driver).await.unwrap();
    let target = Arc::new(RecordingTarget::default());
    let device = PitDevice::new(
        LineInterrupt::new_with_target("pit", target.clone(), 0),
        source.access("pit_test"),
    );
    (time, device, target)
}

async fn set_tick(time: &mut VmTimeKeeper, tick: u64) {
    time.restore(vmcore::vmtime::SavedState::from_vmtime(VmTime::from_100ns(
        (tick * NANOS_PER_TICK).div_ceil(100),
    )))
    .await;
}

fn port_write(device: &mut PitDevice, port: u16, value: u8) {
    device
        .supports_pio()
        .unwrap()
        .io_write(port, &[value])
        .unwrap();
}

fn port_read(device: &mut PitDevice, port: u16) -> u8 {
    let mut value = [0];
    device.io_read(port, &mut value).unwrap();
    value[0]
}

// Test: Program channel 0 terminal-count mode and advance time to expiry.
// Expected: IRQ0 stays low through count and rises only at reload+terminal.
#[async_test]
async fn channel0_terminal_count_drives_irq_at_the_programmed_boundary(driver: DefaultDriver) {
    let (mut time, mut device, target) = new_pit(&driver).await;
    port_write(&mut device, 0x43, 0x30);
    port_write(&mut device, 0x40, 100);
    port_write(&mut device, 0x40, 0);
    set_tick(&mut time, 100).await;
    port_read(&mut device, 0x61);
    assert!(!target.0.lock().last().copied().unwrap_or(false));
    set_tick(&mut time, 101).await;
    port_read(&mut device, 0x61);
    assert_eq!(target.0.lock().last().copied(), Some(true));
    device.reset().await;
    assert_eq!(target.0.lock().last().copied(), Some(false));
}

// Test: Snapshot a latched count after its low byte is read, then restore.
// Expected: Saved high byte stays latched; next latch reflects elapsed ticks.
#[async_test]
async fn checkpoint_preserves_latched_count_and_high_byte_read_phase(driver: DefaultDriver) {
    let (mut time, mut device, _) = new_pit(&driver).await;
    port_write(&mut device, 0x43, 0x30);
    port_write(&mut device, 0x40, 2);
    port_write(&mut device, 0x40, 1);
    set_tick(&mut time, 3).await;
    port_write(&mut device, 0x43, 0xc2);
    assert_eq!(port_read(&mut device, 0x40), 0x30);
    assert_eq!(port_read(&mut device, 0x40), 0);
    let saved = device.save().unwrap();
    device.reset().await;
    device.restore(saved).unwrap();
    set_tick(&mut time, 100).await;
    assert_eq!(port_read(&mut device, 0x40), 1);
    port_write(&mut device, 0x43, 0);
    assert_eq!(port_read(&mut device, 0x40), 0x9f);
    assert_eq!(port_read(&mut device, 0x40), 0);
}

// Test: Program channel 2 with gate low, then raise it through port 0x61.
// Expected: Counting waits for gate; output and refresh toggle are visible.
#[async_test]
async fn channel2_gate_and_output_are_observable_through_port61(driver: DefaultDriver) {
    let (mut time, mut device, _) = new_pit(&driver).await;
    port_write(&mut device, 0x43, 0xb0);
    port_write(&mut device, 0x42, 3);
    port_write(&mut device, 0x42, 0);
    set_tick(&mut time, 10).await;
    assert_eq!(port_read(&mut device, 0x61) & 0x21, 0);
    port_write(&mut device, 0x61, 1);
    assert_eq!(port_read(&mut device, 0x61) & 1, 1);
    set_tick(&mut time, 20).await;
    let first = port_read(&mut device, 0x61);
    let second = port_read(&mut device, 0x61);
    assert_eq!(first & 0x21, 0x21);
    assert_eq!(second & 0x21, 0x21);
    assert_eq!(first ^ second, 0x10);
}

// Test: Advance channel 0 past its deadline and poll without guest I/O.
// Expected: Polling alone raises IRQ0 at expiry and leaves it low before.
#[async_test]
async fn timeout_poll_delivers_the_pit_interrupt_without_guest_io(driver: DefaultDriver) {
    let (mut time, mut device, target) = new_pit(&driver).await;
    port_write(&mut device, 0x43, 0x30);
    port_write(&mut device, 0x40, 100);
    port_write(&mut device, 0x40, 0);
    let mut context = Context::from_waker(Waker::noop());
    set_tick(&mut time, 100).await;
    device
        .supports_poll_device()
        .unwrap()
        .poll_device(&mut context);
    assert!(!target.0.lock().last().copied().unwrap_or(false));
    set_tick(&mut time, 101).await;
    device.poll_device(&mut context);
    assert_eq!(target.0.lock().last().copied(), Some(true));
}

// Test: Program channel 1 using low-only and high-only counter access modes.
// Expected: Each mode loads and returns the selected byte on one write.
#[async_test]
async fn single_byte_counter_modes_load_and_read_the_selected_byte(driver: DefaultDriver) {
    let (mut time, mut device, _) = new_pit(&driver).await;
    port_write(&mut device, 0x43, 0x50);
    port_write(&mut device, 0x41, 0x56);
    set_tick(&mut time, 1).await;
    assert_eq!(port_read(&mut device, 0x41), 0x56);
    port_write(&mut device, 0x43, 0x60);
    port_write(&mut device, 0x41, 0x12);
    set_tick(&mut time, 2).await;
    assert_eq!(port_read(&mut device, 0x41), 0x12);
    assert_eq!(port_read(&mut device, 0x43), u8::MAX);
}

fn assert_pit_invalid_accesses(dev: &mut PitDevice) {
    for size in [0, 2, 4] {
        let mut data = vec![0xa5; size];
        assert!(matches!(
            dev.io_read(0x40, &mut data),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
        assert_eq!(data, vec![0xa5; size]);
        assert!(matches!(
            dev.io_write(0x40, &data),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
    }
    assert!(matches!(
        dev.io_read(0x44, &mut [0]),
        IoResult::Err(IoError::InvalidRegister)
    ));
    assert!(matches!(
        dev.io_write(0x44, &[0]),
        IoResult::Err(IoError::InvalidRegister)
    ));
}

// Test: Snapshot a partial word write and issue bad accesses before finishing.
// Expected: Errors keep staged low byte; restore + high byte loads full word.
#[async_test]
async fn checkpoint_and_invalid_accesses_preserve_partial_counter_writes(driver: DefaultDriver) {
    let (mut time, mut dev, _) = new_pit(&driver).await;
    port_write(&mut dev, 0x43, 0x30);
    port_write(&mut dev, 0x40, 0x34);
    let saved = dev.save().unwrap();
    dev.reset().await;
    dev.restore(saved).unwrap();
    assert_pit_invalid_accesses(&mut dev);
    port_write(&mut dev, 0x40, 0x12);
    set_tick(&mut time, 1).await;
    assert_eq!(port_read(&mut dev, 0x40), 0x34);
    assert_eq!(port_read(&mut dev, 0x40), 0x12);
    let regions = [("main", 0x40..=0x43), ("port61", 0x61..=0x61)];
    assert_eq!(dev.get_static_regions(), &regions);
}

// Test: Restore a PIT checkpoint with last-tick timestamp past current VM time.
// Expected: Restore rejects the invalid time with InvalidSavedState.
#[async_test]
async fn future_last_tick_checkpoint_is_rejected(driver: DefaultDriver) {
    let (_time, mut device, _) = new_pit(&driver).await;
    let mut saved = device.save().unwrap();
    saved.last = VmTime::from_100ns(1);
    assert!(matches!(
        device.restore(saved),
        Err(RestoreError::InvalidSavedState(_))
    ));
}
