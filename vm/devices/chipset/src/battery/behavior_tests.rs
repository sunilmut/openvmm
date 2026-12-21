// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional battery save/restore, notification, and polling behavior tests.

use super::*;
use futures::executor::block_on;
use futures::task::Context;
use test_with_tracing::test;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::line_interrupt::test_helpers::TestLineInterruptTarget;
use vmcore::save_restore::SaveRestore;

fn create_platform_with_interrupt(
    notify_interrupt: LineInterrupt,
    base: u64,
) -> (BatteryDevice, mesh::Sender<HostBatteryUpdate>) {
    let (tx, rx) = mesh::channel::<HostBatteryUpdate>();
    let battery = BatteryDevice::new(
        BatteryRuntimeDeps {
            battery_status_recv: {
                tx.send(HostBatteryUpdate::default());
                rx
            },
            notify_interrupt,
        },
        base,
    );
    (battery, tx)
}

fn read_u32(battery: &mut BatteryDevice, offset: u64) -> u32 {
    let mut bytes = [0; 4];
    let base = *battery.get_static_regions()[0].1.start();
    battery.mmio_read(base + offset, &mut bytes).unwrap();
    u32::from_le_bytes(bytes)
}

fn assert_registers(battery: &mut BatteryDevice, expected: &[(u64, u32)]) {
    for &(offset, value) in expected {
        assert_eq!(read_u32(battery, offset), value, "offset {offset:#x}");
    }
}

fn send_update(
    battery: &mut BatteryDevice,
    update: HostBatteryUpdate,
    sender: &mesh::Sender<HostBatteryUpdate>,
) {
    sender.send(update);
    battery.poll_device(&mut Context::from_waker(std::task::Waker::noop()));
}

fn verify_battery_checkpoint_at_base(base: u64) {
    let target = TestLineInterruptTarget::new_arc();
    let (mut battery, sender) = create_platform_with_interrupt(
        LineInterrupt::new_with_target("battery", target.clone(), 0),
        base,
    );
    send_update(
        &mut battery,
        HostBatteryUpdate {
            battery_present: true,
            charging: true,
            discharging: false,
            rate: 27,
            remaining_capacity: 42,
            max_capacity: 100,
            ac_online: true,
        },
        &sender,
    );
    let expected = [(0, 0x1f), (4, 2), (8, 1350), (12, 2100), (16, 1), (20, 2)];
    let reset_vals = [
        (0, 0xf),
        (4, 0),
        (8, u32::MAX),
        (12, u32::MAX),
        (16, 0),
        (20, 0),
    ];
    assert_registers(&mut battery, &expected);
    assert!(target.is_high(0));
    let saved = battery.save().unwrap();
    block_on(battery.reset());
    assert!(!target.is_high(0));
    assert_registers(&mut battery, &reset_vals);
    battery.restore(saved).unwrap();
    assert_registers(&mut battery, &expected);
    assert!(target.is_high(0));
    battery
        .supports_mmio()
        .unwrap()
        .mmio_write(base + 0x18, &1u32.to_le_bytes())
        .unwrap();
    assert!(target.is_high(0) && read_u32(&mut battery, 0x14) == 2);
    battery
        .mmio_write(base + 0x18, &2u32.to_le_bytes())
        .unwrap();
    assert!(!target.is_high(0) && read_u32(&mut battery, 0x14) == 0);
    let acked = battery.save().unwrap();
    block_on(battery.reset());
    battery.restore(acked).unwrap();
    assert!(!target.is_high(0) && read_u32(&mut battery, 12) == 2100);
    assert_eq!(
        battery.get_static_regions(),
        &[("battery", base..=base + 0x1f)]
    );
}

// Test: Checkpoint battery registers and pending IRQ at x64 and ARM64 bases.
// Expected: Reset clears state, restore recovers it, matching ack clears IRQ.
#[test]
fn checkpoint_restores_registers_and_pending_notification_at_each_mmio_base() {
    verify_battery_checkpoint_at_base(BATTERY_MMIO_REGION_BASE_ADDRESS_X64);
    verify_battery_checkpoint_at_base(BATTERY_MMIO_REGION_BASE_ADDRESS_ARM);
}

fn discharging_update(remaining_capacity: u32) -> HostBatteryUpdate {
    HostBatteryUpdate {
        battery_present: true,
        discharging: true,
        max_capacity: 100,
        remaining_capacity,
        rate: 20,
        ..HostBatteryUpdate::default()
    }
}

// Test: Queue host updates, close channel, and write read-only registers.
// Expected: Polling keeps latest update and read-only writes preserve state.
#[test]
fn polling_drains_updates_and_read_only_writes_preserve_the_latest_state() {
    let target = TestLineInterruptTarget::new_arc();
    let base = BATTERY_MMIO_REGION_BASE_ADDRESS_X64;
    let line = LineInterrupt::new_with_target("battery", target.clone(), 0);
    let (mut battery, sender) = create_platform_with_interrupt(line, base);
    for remaining in [100, 50, 25] {
        sender.send(discharging_update(remaining));
    }
    drop(sender);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for _ in 0..2 {
        battery.supports_poll_device().unwrap().poll_device(&mut cx);
        assert_registers(&mut battery, &[(12, 1250), (8, 1000)]);
        assert!(target.is_high(0));
    }
    for offset in [0, 4, 8, 12, 16, 20, 28] {
        let bytes = u32::MAX.to_le_bytes();
        battery.mmio_write(base + offset, &bytes).unwrap();
    }
    assert_registers(
        &mut battery,
        &[(0, 0x1f), (4, 1), (12, 1250), (20, 2), (28, 0)],
    );
    assert!(target.is_high(0));
}
