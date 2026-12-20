// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use test_with_tracing::test;
use vmcore::line_interrupt::LineSet;
use vmcore::line_interrupt::LineSetTarget;
use vmcore::save_restore::SaveRestore;

const RAM_SIZE: usize = 4096;
const RAM_FILL: u8 = 0xa5;
const GENID_LEN: usize = 16;
const INITIAL_ID: [u8; GENID_LEN] = [0x11; GENID_LEN];
const LINE_ID: u32 = 5;
const IRQ_VECTOR: u32 = 23;
const DEFAULT_ADDR: u32 = 128;
const SECOND_ADDR: u32 = 256;
const RELOCATED_ADDR: u32 = 512;
const BOUNDARY_ADDRS: [u32; 3] = [0, 129, (RAM_SIZE - GENID_LEN) as u32];
const NONUNIFORM_ID_A: [u8; GENID_LEN] = [
    0x00, 0x13, 0x27, 0x3b, 0x4f, 0x53, 0x67, 0x7b, 0x8f, 0x93, 0xa7, 0xbb, 0xcf, 0xd3, 0xe7, 0xff,
];
const NONUNIFORM_ID_B: [u8; GENID_LEN] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

struct Notifications {
    gm: GuestMemory,
    observed_addr: u64,
    events: Mutex<Vec<(u32, bool, [u8; GENID_LEN])>>,
}

impl LineSetTarget for Notifications {
    fn set_irq(&self, vector: u32, high: bool) {
        let mut bytes = [0; GENID_LEN];
        self.gm.read_at(self.observed_addr, &mut bytes).unwrap();
        self.events.lock().push((vector, high, bytes));
    }
}

struct WakeCount(AtomicUsize);

impl std::task::Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn fixture(
    initial_id: [u8; GENID_LEN],
    observed_addr: u64,
) -> (
    GenerationId,
    mesh::Sender<[u8; GENID_LEN]>,
    Arc<Notifications>,
) {
    let gm = GuestMemory::allocate(RAM_SIZE);
    gm.write_at(0, &[RAM_FILL; RAM_SIZE]).unwrap();
    let notifications = Arc::new(Notifications {
        gm: gm.clone(),
        observed_addr,
        events: Mutex::new(Vec::new()),
    });
    let lines = LineSet::new();
    lines.add_target(
        LINE_ID..=LINE_ID,
        IRQ_VECTOR,
        "genid test",
        notifications.clone(),
    );
    let (send, generation_id_recv) = mesh::channel();
    let device = GenerationId::new(
        initial_id,
        GenerationIdRuntimeDeps {
            gm,
            generation_id_recv,
            notify_interrupt: lines.new_line(LINE_ID, "genid").unwrap(),
        },
    );
    (device, send, notifications)
}

fn poll(device: &mut GenerationId) {
    device.poll(&mut Context::from_waker(std::task::Waker::noop()));
}

fn memory(notifications: &Notifications) -> [u8; RAM_SIZE] {
    let mut bytes = [0; RAM_SIZE];
    notifications.gm.read_at(0, &mut bytes).unwrap();
    bytes
}

fn ram_with(writes: &[(u32, [u8; GENID_LEN])]) -> [u8; RAM_SIZE] {
    let mut bytes = [RAM_FILL; RAM_SIZE];
    for &(addr, id) in writes {
        let start = addr as usize;
        bytes[start..start + GENID_LEN].copy_from_slice(&id);
    }
    bytes
}

fn assert_ram(notifications: &Notifications, writes: &[(u32, [u8; GENID_LEN])]) {
    assert_eq!(memory(notifications), ram_with(writes));
}

fn program_pointer(device: &mut GenerationId, low: Option<u32>, high: Option<u32>) {
    if let Some(low) = low {
        device.write_generation_id_low(low);
    }
    if let Some(high) = high {
        device.write_generation_id_high(high);
    }
}

fn pulse(id: [u8; GENID_LEN]) -> [(u32, bool, [u8; GENID_LEN]); 2] {
    [(IRQ_VECTOR, true, id), (IRQ_VECTOR, false, id)]
}

// Test: Program pointer halves in either order, update ID, and reset.
// Expected: Only complete pointers write 16 bytes, programming and reset never
//           pulse, and reset keeps the latest ID while forgetting both halves.
#[test]
fn pointer_programming_and_reset_preserve_memory_boundaries() {
    let updated = [0x22; GENID_LEN];
    for high_first in [false, true] {
        let (mut device, send, notifications) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
        assert_ram(&notifications, &[]);
        if high_first {
            device.write_generation_id_high(0);
            assert_ram(&notifications, &[]);
            device.write_generation_id_low(DEFAULT_ADDR);
        } else {
            device.write_generation_id_low(DEFAULT_ADDR);
            assert_ram(&notifications, &[]);
            device.write_generation_id_high(0);
        }
        assert_ram(&notifications, &[(DEFAULT_ADDR, INITIAL_ID)]);
        assert!(notifications.events.lock().is_empty());
        send.send(updated);
        poll(&mut device);
        assert_ram(&notifications, &[(DEFAULT_ADDR, updated)]);
        notifications.events.lock().clear();
        device.reset();
        device.write_generation_id_low(SECOND_ADDR);
        assert_ram(&notifications, &[(DEFAULT_ADDR, updated)]);
        device.write_generation_id_high(0);
        let both = [(DEFAULT_ADDR, updated), (SECOND_ADDR, updated)];
        assert_ram(&notifications, &both);
        assert!(notifications.events.lock().is_empty());
    }
}

// Test: Queue several IDs, drain them, close the channel, and poll again.
// Expected: Each queued ID is visible before its rising/falling pulse in order,
//           and idle or closed polls emit no extra notifications.
#[test]
fn queued_updates_write_before_each_notification_and_drain_before_close() {
    let (mut device, send, notifications) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
    device.write_generation_id_high(0);
    device.write_generation_id_low(DEFAULT_ADDR);
    poll(&mut device);
    assert!(notifications.events.lock().is_empty());
    for marker in [0x81, 0x00, 0xff] {
        send.send([marker; GENID_LEN]);
    }
    drop(send);
    poll(&mut device);
    assert_eq!(
        *notifications.events.lock(),
        [0x81, 0x00, 0xff]
            .into_iter()
            .flat_map(|marker| pulse([marker; GENID_LEN]))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        memory(&notifications),
        ram_with(&[(DEFAULT_ADDR, [0xff; GENID_LEN])])
    );
    poll(&mut device);
    assert_eq!(notifications.events.lock().len(), 6);
}

// Test: Receive IDs before pointer completion and with an unmapped high half,
//       then repair the high half to a valid guest RAM address.
// Expected: Updates still notify without corrupting RAM, and repairing the
//           pointer publishes the latest ID without another pulse.
#[test]
fn missing_and_unmapped_pointers_recover_with_latest_id() {
    let (mut device, send, notifications) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
    send.send([0x33; GENID_LEN]);
    poll(&mut device);
    assert_eq!(memory(&notifications), ram_with(&[]));
    device.write_generation_id_low(DEFAULT_ADDR);
    device.write_generation_id_high(1);
    send.send([0x44; GENID_LEN]);
    poll(&mut device);
    assert_eq!(memory(&notifications), ram_with(&[]));
    let fill = [RAM_FILL; GENID_LEN];
    let expected_events: Vec<_> = [fill, fill].into_iter().flat_map(pulse).collect();
    assert_eq!(*notifications.events.lock(), expected_events);
    device.write_generation_id_high(0);
    assert_eq!(
        memory(&notifications),
        ram_with(&[(DEFAULT_ADDR, [0x44; GENID_LEN])])
    );
    assert_eq!(notifications.events.lock().len(), 4);
}

// Test: Save with only the low pointer half set, mutate state, and restore.
// Expected: Restore neither writes nor notifies; completing the restored
//           pointer publishes the saved ID at the saved address.
#[test]
fn restoring_partial_pointer_and_id_has_no_unsolicited_side_effects() {
    let (mut device, send, notifications) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
    send.send([0x55; GENID_LEN]);
    poll(&mut device);
    device.write_generation_id_low(DEFAULT_ADDR);
    let saved = device.save().unwrap();
    device.write_generation_id_high(0);
    send.send([0x66; GENID_LEN]);
    poll(&mut device);
    device.reset();
    notifications.gm.write_at(0, &[RAM_FILL; RAM_SIZE]).unwrap();
    notifications.events.lock().clear();
    device.restore(saved).unwrap();
    assert_eq!(memory(&notifications), ram_with(&[]));
    assert!(notifications.events.lock().is_empty());
    device.write_generation_id_high(0);
    assert_eq!(
        memory(&notifications),
        ram_with(&[(DEFAULT_ADDR, [0x55; GENID_LEN])])
    );
    assert!(notifications.events.lock().is_empty());
}

// Test: Invoke the force_update command with false, malformed, and true inputs.
// Expected: Rejected/no-op values leave RAM and IRQs unchanged; true writes the
//           generated ID before one pulse and retains it across reset.
#[test]
fn force_update_command_publishes_before_interrupt_without_inspect_oracle() {
    let (mut device, _send, notifications) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
    device.write_generation_id_low(DEFAULT_ADDR);
    device.write_generation_id_high(0);
    let before = memory(&notifications);
    for value in ["false", "not-a-boolean"] {
        // Inspect is only the command transport, never the outcome oracle.
        drop(inspect::update("force_update", value, &mut device));
        assert_eq!(memory(&notifications), before);
        assert!(notifications.events.lock().is_empty());
    }
    drop(inspect::update("force_update", "true", &mut device));
    let bytes = memory(&notifications);
    let start = DEFAULT_ADDR as usize;
    let generated: [u8; GENID_LEN] = bytes[start..start + GENID_LEN].try_into().unwrap();
    assert_eq!(&bytes[..start], &before[..start]);
    assert_eq!(&bytes[start + GENID_LEN..], &before[start + GENID_LEN..]);
    assert_eq!(*notifications.events.lock(), pulse(generated));
    device.reset();
    device.write_generation_id_low(SECOND_ADDR);
    assert_eq!(memory(&notifications), bytes);
    device.write_generation_id_high(0);
    assert_eq!(
        memory(&notifications),
        ram_with(&[(DEFAULT_ADDR, generated), (SECOND_ADDR, generated)])
    );
    assert_eq!(notifications.events.lock().len(), 2);
}

// Test: Publish a nonuniform ID at zero, an unaligned address, and RAM end.
// Expected: All 16 bytes retain their order, surrounding RAM is unchanged, and
//           moving the pointer republishes the ID without another interrupt.
#[test]
fn publication_preserves_byte_order_at_memory_boundaries() {
    let obs = DEFAULT_ADDR as usize;
    for address in BOUNDARY_ADDRS {
        let (mut device, send, notifications) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
        device.write_generation_id_high(0);
        device.write_generation_id_low(address);
        send.send(NONUNIFORM_ID_A);
        poll(&mut device);

        let expected = ram_with(&[(address, NONUNIFORM_ID_A)]);
        assert_eq!(memory(&notifications), expected);
        let at_irq: [u8; GENID_LEN] = expected[obs..obs + GENID_LEN].try_into().unwrap();
        assert_eq!(*notifications.events.lock(), pulse(at_irq));

        device.write_generation_id_low(RELOCATED_ADDR);
        assert_eq!(
            memory(&notifications),
            ram_with(&[
                (address, NONUNIFORM_ID_A),
                (RELOCATED_ADDR, NONUNIFORM_ID_A)
            ])
        );
        assert_eq!(notifications.events.lock().len(), 2);
    }
}

// Test: Reset a programmed device and then program the high half first.
// Expected: Reset forgets the old low half, and only the completed new pointer
//           publishes the retained ID; neither reset nor programming notifies.
#[test]
fn reset_forgets_low_half_before_high_first_reprogramming() {
    let (mut device, send, notifications) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
    device.write_generation_id_low(DEFAULT_ADDR);
    device.write_generation_id_high(0);
    send.send([0x72; GENID_LEN]);
    poll(&mut device);
    notifications.events.lock().clear();
    assert_eq!(
        memory(&notifications),
        ram_with(&[(DEFAULT_ADDR, [0x72; GENID_LEN])])
    );

    device.reset();
    notifications
        .gm
        .write_at(u64::from(DEFAULT_ADDR), &[RAM_FILL; GENID_LEN])
        .unwrap();
    device.write_generation_id_high(0);
    assert_eq!(memory(&notifications), ram_with(&[]));
    assert!(notifications.events.lock().is_empty());

    device.write_generation_id_low(SECOND_ADDR);
    assert_eq!(
        memory(&notifications),
        ram_with(&[(SECOND_ADDR, [0x72; GENID_LEN])])
    );
    assert!(notifications.events.lock().is_empty());
}

// Test: Restore absent, low-only, high-only, and complete pointers into fresh
//       guest RAM.
// Expected: Restore has no memory or IRQ effects; each saved half, including a
//           zero high half, controls when the saved ID becomes visible.
#[test]
fn fresh_restore_preserves_each_pointer_completeness_state() {
    let complete = [(DEFAULT_ADDR, NONUNIFORM_ID_B)];
    for (low_set, high_set) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut source, send, _) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
        send.send(NONUNIFORM_ID_B);
        poll(&mut source);
        program_pointer(
            &mut source,
            low_set.then_some(DEFAULT_ADDR),
            high_set.then_some(0),
        );
        let saved = source.save().unwrap();
        let (mut restored, _send, notifications) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
        restored.restore(saved).unwrap();
        assert_ram(&notifications, &[]);
        assert!(notifications.events.lock().is_empty());
        if high_set {
            restored.write_generation_id_low(DEFAULT_ADDR);
        } else {
            restored.write_generation_id_high(0);
        }
        assert_ram(
            &notifications,
            if low_set || high_set { &complete } else { &[] },
        );
        program_pointer(&mut restored, Some(DEFAULT_ADDR), Some(0));
        assert_ram(&notifications, &complete);
        assert!(notifications.events.lock().is_empty());
    }
}

// Test: Restore a snapshot into a reset destination with an already queued ID.
// Expected: Restore neither drains the queue nor writes RAM; polling later
//           publishes the destination's queued ID at the restored pointer.
#[test]
fn restore_keeps_destination_runtime_and_queued_notification() {
    let (mut source, source_send, _) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
    source.write_generation_id_low(DEFAULT_ADDR);
    source.write_generation_id_high(0);
    source_send.send([0x35; GENID_LEN]);
    poll(&mut source);
    let saved = source.save().unwrap();

    let (mut dest, dest_send, notifications) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
    dest.write_generation_id_low(SECOND_ADDR);
    dest.write_generation_id_high(0);
    dest.reset();
    notifications.gm.write_at(0, &[RAM_FILL; RAM_SIZE]).unwrap();
    dest_send.send([0x57; GENID_LEN]);
    dest.restore(saved).unwrap();
    assert_eq!(memory(&notifications), ram_with(&[]));
    assert!(notifications.events.lock().is_empty());

    poll(&mut dest);
    assert_eq!(
        memory(&notifications),
        ram_with(&[(DEFAULT_ADDR, [0x57; GENID_LEN])])
    );
    assert_eq!(*notifications.events.lock(), pulse([0x57; GENID_LEN]));
}

// Test: Poll both source and restored destination devices independently.
// Expected: Each device retains its own memory, receiver, and interrupt target
//           without cross-talk after save and restore.
#[test]
fn restore_isolates_source_and_destination_runtimes() {
    let (mut source, source_send, source_notes) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
    source.write_generation_id_low(DEFAULT_ADDR);
    source.write_generation_id_high(0);
    source_send.send([0x35; GENID_LEN]);
    poll(&mut source);
    let saved = source.save().unwrap();
    source_notes.events.lock().clear();
    source_send.send([0x46; GENID_LEN]);

    let (mut dest, dest_send, dest_notes) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
    dest.restore(saved).unwrap();
    dest_send.send([0x57; GENID_LEN]);
    poll(&mut dest);
    assert_ram(&source_notes, &[(DEFAULT_ADDR, [0x35; GENID_LEN])]);
    assert!(source_notes.events.lock().is_empty());

    poll(&mut source);
    assert_ram(&source_notes, &[(DEFAULT_ADDR, [0x46; GENID_LEN])]);
    assert_eq!(*source_notes.events.lock(), pulse([0x46; GENID_LEN]));
    assert_ram(&dest_notes, &[(DEFAULT_ADDR, [0x57; GENID_LEN])]);
    assert_eq!(dest_notes.events.lock().len(), 2);
}

// Test: Poll an empty receiver with a counting waker, then send and close it.
// Expected: Both transitions wake the consumer synchronously; only the sent ID
//           writes guest RAM and emits one complete IRQ pulse.
#[test]
fn pending_poll_registers_waker_for_update_and_close() {
    let (mut device, send, notifications) = fixture(INITIAL_ID, u64::from(DEFAULT_ADDR));
    device.write_generation_id_low(DEFAULT_ADDR);
    device.write_generation_id_high(0);
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = std::task::Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    device.poll(&mut cx);
    assert!(notifications.events.lock().is_empty());

    send.send([0x83; GENID_LEN]);
    assert!(wakes.0.load(Ordering::SeqCst) > 0);
    device.poll(&mut cx);
    let expected = ram_with(&[(DEFAULT_ADDR, [0x83; GENID_LEN])]);
    assert_eq!(memory(&notifications), expected);
    assert_eq!(*notifications.events.lock(), pulse([0x83; GENID_LEN]));

    wakes.0.store(0, Ordering::SeqCst);
    drop(send);
    assert!(wakes.0.load(Ordering::SeqCst) > 0);
    device.poll(&mut cx);
    assert_eq!(memory(&notifications), expected);
    assert_eq!(notifications.events.lock().len(), 2);
}
