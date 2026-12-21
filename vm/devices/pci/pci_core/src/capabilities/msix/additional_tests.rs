// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional unit tests for MSI-X irqfd routing, masking, and checkpoints.

use super::*;
use crate::msi::MsiConnection;
use crate::test_helpers::TestPciInterruptController;
use crate::test_helpers::read_cap_u32;
use crate::test_helpers::write_cap_u32;
use pal_event::Event;
use parking_lot::Mutex;
use test_with_tracing::test;
use vmcore::irqfd::IrqFd;
use vmcore::irqfd::IrqFdRoute;
use vmcore::save_restore::ProtobufSaveRestore;
use vmcore::save_restore::RestoreError;

#[derive(Debug, Clone, PartialEq)]
enum RouteCall {
    SetMsi { address: u64, data: u32 },
    ClearMsi,
}

struct MockIrqFdRoute {
    event: Event,
    calls: Arc<Mutex<Vec<RouteCall>>>,
}

impl IrqFdRoute for MockIrqFdRoute {
    fn event(&self) -> &Event {
        &self.event
    }

    fn enable(&self, address: u64, data: u32, _devid: Option<u32>) {
        self.calls.lock().push(RouteCall::SetMsi { address, data });
    }

    fn disable(&self) {
        self.calls.lock().push(RouteCall::ClearMsi);
    }
}

struct FailingIrqFd;
impl IrqFd for FailingIrqFd {
    fn new_irqfd_route(&self) -> anyhow::Result<Box<dyn IrqFdRoute>> {
        anyhow::bail!("injected irqfd allocation failure")
    }
}

fn mock_irqfd(count: usize) -> (Arc<dyn IrqFd>, Vec<Arc<Mutex<Vec<RouteCall>>>>) {
    let logs: Vec<_> = (0..count)
        .map(|_| Arc::new(Mutex::new(Vec::new())))
        .collect();
    struct MockIrqFd {
        routes: Mutex<Vec<Arc<Mutex<Vec<RouteCall>>>>>,
    }
    impl IrqFd for MockIrqFd {
        fn new_irqfd_route(&self) -> anyhow::Result<Box<dyn IrqFdRoute>> {
            let calls = self.routes.lock().remove(0);
            Ok(Box::new(MockIrqFdRoute {
                event: Event::new(),
                calls,
            }))
        }
    }
    (
        Arc::new(MockIrqFd {
            routes: Mutex::new(logs.clone()),
        }),
        logs,
    )
}

fn setup_msix(
    count: u16,
) -> (
    MsiConnection,
    TestPciInterruptController,
    MsixEmulator,
    impl PciCapability,
) {
    let connection = MsiConnection::new();
    let controller = TestPciInterruptController::new();
    connection.connect(controller.signal_msi());
    let (emulator, capability) = MsixEmulator::new(2, count, &connection.target());
    (connection, controller, emulator, capability)
}

fn program_vector(table: &mut MsixEmulator, index: u64, addr: u64, data: u32, masked: bool) {
    let base = index * 16;
    table.write_u32(base, addr as u32);
    table.write_u32(base + 4, (addr >> 32) as u32);
    table.write_u32(base + 8, data);
    table.write_u32(base + 12, u32::from(masked));
}

// Test: Request irqfd events before setup, after failure, and after recovery.
// Expected: Userspace MSI survives failure; recovered handles share one event.
#[test]
fn lazy_route_allocation_recovers_and_reuses_the_same_event() {
    let (connection, controller, mut emulator, mut cap) = setup_msix(1);
    program_vector(&mut emulator, 0, 0xfee04000, 0x81, false);
    write_cap_u32(&mut cap, 0, 0x80000000);
    assert!(emulator.interrupt(0).unwrap().event().is_none());
    connection.connect_irqfd(Arc::new(FailingIrqFd));
    let interrupt = emulator.interrupt(0).unwrap();
    assert!(interrupt.event().is_none());
    interrupt.deliver();
    assert_eq!(controller.get_next_interrupt(), Some((0xfee04000, 0x81)));
    let (irqfd, logs) = mock_irqfd(1);
    connection.connect_irqfd(irqfd);
    let (first_irq, second_irq) = (
        emulator.interrupt(0).unwrap(),
        emulator.interrupt(0).unwrap(),
    );
    let (first, second) = (first_irq.event().unwrap(), second_irq.event().unwrap());
    first.signal();
    assert!(second.try_wait());
    assert!(!first.try_wait());
    assert_eq!(
        *logs[0].lock(),
        [RouteCall::SetMsi {
            address: 0xfee04000,
            data: 0x81
        }]
    );
    assert_eq!(controller.get_next_interrupt(), None);
}

// Test: Write the MSI-X table and pending-array location registers.
// Expected: Identity, size, and locations stay fixed; PBA bits remain readable.
#[test]
fn table_and_pending_array_locations_are_read_only() {
    let connection = MsiConnection::new();
    let (emulator, mut cap) = MsixEmulator::new(2, 64, &connection.target());
    assert_eq!(cap.capability_id(), CapabilityId::MSIX);
    assert_eq!(cap.len(), 12);
    emulator.set_pending_bit(63);
    write_cap_u32(&mut cap, 4, u32::MAX);
    write_cap_u32(&mut cap, 8, 0);
    assert_eq!(read_cap_u32(&cap, 4), 2);
    assert_eq!(read_cap_u32(&cap, 8), 0x402);
    assert_eq!(emulator.read_u32(0x404), 0x80000000);
    assert_eq!(read_cap_u32(&cap, 0), 0x003f0011);
}

// Test: Trigger a masked vector repeatedly, unmask, then disable and re-enable.
// Expected: Pending interrupts coalesce and each unmask delivers once.
#[test]
fn masked_pending_interrupts_coalesce_and_reenable_once() {
    let (_conn, controller, mut table, mut cap) = setup_msix(2);
    program_vector(&mut table, 0, 0x1fee00000, 0x42, true);
    let interrupt = table.interrupt(0).unwrap();
    interrupt.deliver();
    interrupt.deliver();
    assert_eq!(controller.get_next_interrupt(), None);
    write_cap_u32(&mut cap, 0, 0x80000000);
    assert_eq!(controller.get_next_interrupt(), None);
    table.write_u32(12, 0);
    assert_eq!(controller.get_next_interrupt(), Some((0x1fee00000, 0x42)));
    assert_eq!(controller.get_next_interrupt(), None);
    write_cap_u32(&mut cap, 0, 0);
    interrupt.deliver();
    assert_eq!(controller.get_next_interrupt(), None);
    write_cap_u32(&mut cap, 0, 0x80000000);
    assert_eq!(controller.get_next_interrupt(), Some((0x1fee00000, 0x42)));
    assert_eq!(controller.get_next_interrupt(), None);
}

fn read_vector(table: &MsixEmulator, index: u64) -> (u32, u32, u32, u32) {
    let base = index * 16;
    (
        table.read_u32(base),
        table.read_u32(base + 4),
        table.read_u32(base + 8),
        table.read_u32(base + 12),
    )
}

// Test: Reset configured vectors and access PBA and out-of-range offsets.
// Expected: Registers reset, delivery stops, out-of-range accesses are inert.
#[test]
fn reset_clears_table_and_disables_delivery() {
    let (_conn, controller, mut table, mut cap) = setup_msix(3);
    assert_eq!(table.bar_len(), 52);
    write_cap_u32(&mut cap, 0, 0x80000000);
    for index in 0..3 {
        program_vector(&mut table, index, 0xfee00000, 0x40 + index as u32, false);
    }
    cap.reset();
    assert_eq!(read_cap_u32(&cap, 0), 0x00020011);
    for index in 0..3 {
        assert_eq!(read_vector(&table, index), (0, 0, 0, 1));
    }
    table.interrupt(0).unwrap().deliver();
    assert_eq!(controller.get_next_interrupt(), None);
    assert_eq!(table.read_u32(48), 1);
    table.write_u32(48, 0);
    assert_eq!(table.read_u32(48), 1);
    assert!(table.interrupt(3).is_none());
    table.set_pending_bit(3);
    assert_eq!(table.read_u32(48), 1);
    table.write_u32(52, u32::MAX);
    assert_eq!(table.read_u32(52), 0);
}

// Test: Save a disabled MSI-X table with a pending vector, reset, and restore.
// Expected: Registers and PBA restore; enabling delivers the pending MSI once.
#[test]
fn checkpoint_restores_pending_vector_registers_and_delivery() {
    let (_conn, controller, mut table, mut cap) = setup_msix(2);
    program_vector(&mut table, 1, 0x2fee01000, 0x51, false);
    table.set_pending_bit(1);
    let saved = ProtobufSaveRestore::save(&mut cap).unwrap();
    cap.reset();
    assert_eq!(table.read_u32(16), 0);
    ProtobufSaveRestore::restore(&mut cap, saved).unwrap();
    assert_eq!(
        (
            table.read_u32(16),
            table.read_u32(20),
            table.read_u32(24),
            table.read_u32(28)
        ),
        (0xfee01000, 2, 0x51, 0)
    );
    assert_eq!(table.read_u32(32), 2);
    assert_eq!(controller.get_next_interrupt(), None);
    write_cap_u32(&mut cap, 0, 0x80000000);
    assert_eq!(controller.get_next_interrupt(), Some((0x2fee01000, 0x51)));
    assert_eq!(controller.get_next_interrupt(), None);
    assert_eq!(table.read_u32(32), 0);
}

// Test: Restore a saved MSI-X capability into a different vector count.
// Expected: The checkpoint is rejected as RestoreError::InvalidSavedState.
#[test]
fn checkpoint_rejects_mismatched_vector_count() {
    let connection = MsiConnection::new();
    let (_, mut source) = MsixEmulator::new(2, 1, &connection.target());
    let saved = ProtobufSaveRestore::save(&mut source).unwrap();
    let (_, mut destination) = MsixEmulator::new(2, 2, &connection.target());
    assert!(matches!(
        ProtobufSaveRestore::restore(&mut destination, saved),
        Err(RestoreError::InvalidSavedState(_))
    ));
}

// IGNORED: The known function-mask regression still delivers masked interrupts.
//          Keep the failing requirement until a product fix lands.
//
// Test: Set the MSI-X function mask after proving an unmasked vector delivers.
// Expected: Function mask defers delivery; clearing it replays one pending MSI.
#[test]
#[ignore = "known product bug: MSI-X function mask is ignored and interrupts still deliver"]
fn known_bug_function_mask_defers_unmasked_vector_until_cleared() {
    let (_conn, controller, mut table, mut cap) = setup_msix(1);
    program_vector(&mut table, 0, 0xfee01000, 0x61, false);
    write_cap_u32(&mut cap, 0, 0x80000000);
    let interrupt = table.interrupt(0).unwrap();
    interrupt.deliver();
    assert_eq!(controller.get_next_interrupt(), Some((0xfee01000, 0x61)));
    assert_eq!(controller.get_next_interrupt(), None);
    write_cap_u32(&mut cap, 0, 0xc0000000);
    interrupt.deliver();
    interrupt.deliver();
    assert_eq!(controller.get_next_interrupt(), None);
    assert_eq!(read_cap_u32(&cap, 0) & 0xc0000000, 0xc0000000);
    assert_eq!(table.read_u32(16), 1);
    write_cap_u32(&mut cap, 0, 0x80000000);
    assert_eq!(controller.get_next_interrupt(), Some((0xfee01000, 0x61)));
    assert_eq!(controller.get_next_interrupt(), None);
    assert_eq!(table.read_u32(16), 0);
}

// Test: Retarget a masked pending vector while reading PBA and using another.
// Expected: PBA keeps pending bit; unmasking replays only the updated message.
#[test]
fn pending_retarget_preserves_vector_identity_and_latest_message() {
    let (_conn, controller, mut table, mut cap) = setup_msix(2);
    program_vector(&mut table, 0, 0x1fee01000, 0x61, false);
    program_vector(&mut table, 1, 0x2fee02000, 0x62, true);
    write_cap_u32(&mut cap, 0, 0x80000000);
    let (active, masked) = (table.interrupt(0).unwrap(), table.interrupt(1).unwrap());
    for _ in 0..3 {
        masked.deliver();
    }
    assert_eq!(controller.get_next_interrupt(), None);
    table.write_u32(32, u32::MAX);
    assert_eq!((table.read_u32(32), table.read_u32(32)), (2, 2));
    program_vector(&mut table, 1, 0x3fee03000, 0x73, true);
    active.deliver();
    assert_eq!(controller.get_next_interrupt(), Some((0x1fee01000, 0x61)));
    assert_eq!(table.read_u32(32), 2);
    table.write_u32(28, 0);
    assert_eq!(controller.get_next_interrupt(), Some((0x3fee03000, 0x73)));
    assert_eq!(table.read_u32(32), 0);
    table.write_u32(28, 0);
    assert_eq!(controller.get_next_interrupt(), None);
    masked.deliver();
    assert_eq!(controller.get_next_interrupt(), Some((0x3fee03000, 0x73)));
    assert_eq!(controller.get_next_interrupt(), None);
}
