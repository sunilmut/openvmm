// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional ACPI power management register, timer, and remapping tests.

use super::*;
use chipset_device::pio::ExternallyManagedPortIoIntercepts;
use pal_async::DefaultDriver;
use pal_async::async_test;
use parking_lot::Mutex;
use std::sync::Arc;
use vmcore::save_restore::SaveRestore;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;

const BASE: u16 = 0x1000;

struct PioRegion(Option<u16>);

impl ControlPortIoIntercept for PioRegion {
    fn region_name(&self) -> &str {
        "pm"
    }
    fn map(&mut self, addr: u16) {
        self.0 = Some(addr);
    }
    fn unmap(&mut self) {
        self.0 = None;
    }
    fn addr(&self) -> Option<u16> {
        self.0
    }
    fn len(&self) -> u16 {
        0x37
    }
    fn offset_of(&self, addr: u16) -> Option<u16> {
        addr.checked_sub(self.0?)
            .filter(|offset| *offset < self.len())
    }
}

struct RecordingAssist(Arc<Mutex<Vec<Option<u16>>>>);

impl PmTimerAssist for RecordingAssist {
    fn set(&self, port: Option<u16>) {
        self.0.lock().push(port);
    }
}

async fn new_pm(
    driver: &DefaultDriver,
    assist: Option<Box<dyn PmTimerAssist>>,
) -> (VmTimeKeeper, PowerManagementDevice) {
    let time = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
    let access = time.builder().build(driver).await.unwrap();
    let mut pm = PowerManagementDevice::new(
        Box::new(|_| panic!("unexpected power action")),
        LineInterrupt::detached(),
        &mut ExternallyManagedPortIoIntercepts,
        access.access("pm"),
        Some(EnableAcpiMode {
            default_pio_dynamic: BASE,
        }),
        assist,
        None,
    );
    pm.rt.pio_dynamic = Box::new(PioRegion(Some(BASE)));
    (time, pm)
}

fn write(pm: &mut PowerManagementDevice, reg: DynReg, value: u16) {
    pm.io_write(BASE + u16::from(reg.0), &value.to_le_bytes())
        .unwrap();
}

fn gpe_status(pm: &mut PowerManagementDevice) -> u16 {
    let mut data = [0; 2];
    pm.io_read(BASE + u16::from(DynReg::GEN_PURPOSE_STATUS.0), &mut data)
        .unwrap();
    u16::from_le_bytes(data)
}

fn read(pm: &mut PowerManagementDevice, reg: DynReg) -> u32 {
    let mut data = [0; 4];
    pm.supports_pio()
        .unwrap()
        .io_read(BASE + u16::from(reg.0), &mut data)
        .unwrap();
    u32::from_le_bytes(data)
}

// Test: Construct, relocate, unmap, and reset a PM device with timer assist.
// Expected: Timer-assist callbacks disable first and track mapped timer port.
#[async_test]
async fn timer_assist_tracks_construction_remapping_unmapping_and_reset(driver: DefaultDriver) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let (_time, mut pm) = new_pm(&driver, Some(Box::new(RecordingAssist(calls.clone())))).await;
    assert_eq!(*calls.lock(), [None, Some(0x1008)]);
    pm.update_dynamic_pio_mappings(Some(0x2000));
    assert_eq!(*calls.lock(), [None, Some(0x1008), Some(0x2008)]);
    pm.update_dynamic_pio_mappings(None);
    assert_eq!(*calls.lock(), [None, Some(0x1008), Some(0x2008), None]);
    pm.reset().await;
    assert_eq!(
        *calls.lock(),
        [None, Some(0x1008), Some(0x2008), None, None, Some(0x1008)]
    );
    assert_eq!(read(&mut pm, DynReg::CONTROL), 1);
}

// Test: Program all writable control fields and checkpoint across reset.
// Expected: Reserved bits stay clear and every programmed register restores.
#[async_test]
async fn writable_register_masks_and_checkpoint_round_trip(driver: DefaultDriver) {
    let (_time, mut pm) = new_pm(&driver, None).await;
    let registers = [
        (DynReg::RESUME_ENABLE, 0x0521),
        (DynReg::GEN_PURPOSE_ENABLE, 0x0f01),
        (DynReg::PROC_CONTROL, 0x00023e1e),
        (DynReg::GLOBAL_ENABLE, 0x8d13),
        (DynReg::GLOBAL_CONTROL, 0x0701ffe5),
        (DynReg::DEVICE_CONTROL, u32::MAX),
    ];
    for (reg, expected) in registers {
        pm.io_write(BASE + u16::from(reg.0), &u32::MAX.to_le_bytes())
            .unwrap();
        assert_eq!(read(&mut pm, reg), expected, "register {reg:?}");
    }
    let saved = pm.save().unwrap();
    pm.reset().await;
    for (reg, _) in registers {
        assert_eq!(read(&mut pm, reg), 0);
    }
    pm.restore(saved).unwrap();
    for (reg, expected) in registers {
        assert_eq!(read(&mut pm, reg), expected, "restored register {reg:?}");
    }
}

// Test: Rewrite individual byte lanes in processor and device control regs.
// Expected: Written lane updates, neighbors survive, reserved bits stay 0.
#[async_test]
async fn byte_lane_writes_preserve_neighboring_control_bytes(driver: DefaultDriver) {
    let (_time, mut pm) = new_pm(&driver, None).await;
    let dev = BASE + u16::from(DynReg::DEVICE_CONTROL.0);
    let proc = BASE + u16::from(DynReg::PROC_CONTROL.0);
    pm.io_write(dev, &0x12345678u32.to_le_bytes()).unwrap();
    pm.io_write(dev + 1, &[0xab]).unwrap();
    assert_eq!(read(&mut pm, DynReg::DEVICE_CONTROL), 0x1234ab78);
    let mut middle = [0; 2];
    pm.io_read(dev + 1, &mut middle).unwrap();
    assert_eq!(middle, [0xab, 0x34]);
    pm.io_write(proc, &u32::MAX.to_le_bytes()).unwrap();
    pm.io_write(proc + 1, &[0]).unwrap();
    assert_eq!(read(&mut pm, DynReg::PROC_CONTROL), 0x0002001e);
    pm.io_write(proc, &[0x12]).unwrap();
    assert_eq!(read(&mut pm, DynReg::PROC_CONTROL), 0x00020012);
}

// Test: Request sleep states, unsupported states, and reset values via ports.
// Expected: Only enabled S5, enabled S4, and RESET_VALUE trigger callbacks.
#[async_test]
async fn sleep_and_reset_commands_deliver_only_the_requested_power_actions(driver: DefaultDriver) {
    let (_time, mut pm) = new_pm(&driver, None).await;
    let actions = Arc::new(Mutex::new(Vec::new()));
    let recorded = actions.clone();
    *pm.power_action() = Box::new(move |action| {
        recorded.lock().push(match action {
            PowerAction::PowerOff => "off",
            PowerAction::Hibernate => "hibernate",
            PowerAction::Reboot => "reboot",
        })
    });
    write(&mut pm, DynReg::CONTROL, 0x0401);
    write(&mut pm, DynReg::CONTROL, 0x2801);
    assert!(actions.lock().is_empty());
    write(&mut pm, DynReg::CONTROL, 0x2001);
    write(&mut pm, DynReg::CONTROL, 0x2401);
    pm.io_write(BASE + u16::from(DynReg::RESET.0), &[RESET_VALUE ^ 0xff])
        .unwrap();
    assert_eq!(*actions.lock(), ["off", "hibernate"]);
    pm.io_write(BASE + u16::from(DynReg::RESET.0), &[RESET_VALUE])
        .unwrap();
    assert_eq!(*actions.lock(), ["off", "hibernate", "reboot"]);
}

// Test: Advance VM time by 1s and past 32-bit timer wrap, then write timer.
// Expected: Reads use 3.579545 MHz VM time with wrap and ignore writes.
#[async_test]
async fn timer_uses_vm_time_wraps_and_ignores_writes(driver: DefaultDriver) {
    let (mut time, mut pm) = new_pm(&driver, None).await;
    assert_eq!(read(&mut pm, DynReg::TIMER), 0);
    time.restore(vmcore::vmtime::SavedState::from_vmtime(VmTime::from_100ns(
        10_000_000,
    )))
    .await;
    assert_eq!(read(&mut pm, DynReg::TIMER), 3_579_545);
    pm.io_write(BASE + u16::from(DynReg::TIMER.0), &u32::MAX.to_le_bytes())
        .unwrap();
    assert_eq!(read(&mut pm, DynReg::TIMER), 3_579_545);
    time.restore(vmcore::vmtime::SavedState::from_vmtime(VmTime::from_100ns(
        12_000_000_000,
    )))
    .await;
    assert_eq!(read(&mut pm, DynReg::TIMER), 486_704);
}

fn assert_unmapped(pm: &mut PowerManagementDevice, port: u16, check_write: bool) {
    assert!(matches!(
        pm.io_read(port, &mut [0; 2]),
        IoResult::Err(IoError::InvalidRegister)
    ));
    if check_write {
        assert!(matches!(
            pm.io_write(port, &[0; 2]),
            IoResult::Err(IoError::InvalidRegister)
        ));
    }
}

// Test: Relocate and unmap the dynamic I/O window with a latched GPE event.
// Expected: Only active window responds, state survives, reset restores ACPI.
#[async_test]
async fn remapping_preserves_registers_and_reset_restores_the_default_window(
    driver: DefaultDriver,
) {
    let (_time, mut pm) = new_pm(&driver, None).await;
    pm.supports_line_interrupt_target()
        .unwrap()
        .set_irq(8, true);
    pm.set_irq(8, false);
    pm.update_dynamic_pio_mappings(Some(0x2000));
    assert_unmapped(&mut pm, BASE, false);
    let mut status = [0; 2];
    let gpe_port = 0x2000 + u16::from(DynReg::GEN_PURPOSE_STATUS.0);
    pm.io_read(gpe_port, &mut status).unwrap();
    assert_eq!(u16::from_le_bytes(status), 0x100);
    pm.update_dynamic_pio_mappings(None);
    assert_unmapped(&mut pm, 0x2000, true);
    pm.reset().await;
    assert_eq!(read(&mut pm, DynReg::CONTROL), 1);
    assert_eq!(gpe_status(&mut pm), 0);
    assert_eq!(pm.valid_lines(), &[0..=15]);
}

// Test: Access inert processor/input registers and unused holes in PM window.
// Expected: Inert registers and holes read zero and ignore writes quietly.
#[async_test]
async fn inert_registers_and_holes_ignore_writes(driver: DefaultDriver) {
    let (_time, mut pm) = new_pm(&driver, None).await;
    for offset in [0x06, 0x14, 0x15, 0x16, 0x24, 0x30, 0x31, 0x32] {
        pm.io_write(BASE + offset, &[0xff]).unwrap();
        let mut value = [0xa5];
        pm.io_read(BASE + offset, &mut value).unwrap();
        assert_eq!(value, [0], "offset {offset:#x}");
    }
}
