// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use parking_lot::Mutex;
use std::sync::Arc;
use test_with_tracing::test;
use vmcore::line_interrupt::LineSet;
use vmcore::line_interrupt::LineSetTarget;
use vmcore::save_restore::SaveRestore;

struct Notifications {
    gm: GuestMemory,
    events: Mutex<Vec<(u32, bool, [u8; 16])>>,
}

impl LineSetTarget for Notifications {
    fn set_irq(&self, vector: u32, high: bool) {
        let mut bytes = [0; 16];
        self.gm.read_at(128, &mut bytes).unwrap();
        self.events.lock().push((vector, high, bytes));
    }
}

fn fixture() -> (GenerationId, mesh::Sender<[u8; 16]>, Arc<Notifications>) {
    let gm = GuestMemory::allocate(4096);
    gm.write_at(0, &[0xa5; 4096]).unwrap();
    let notifications = Arc::new(Notifications {
        gm: gm.clone(),
        events: Mutex::new(Vec::new()),
    });
    let lines = LineSet::new();
    lines.add_target(5..=5, 23, "genid test", notifications.clone());
    let (send, generation_id_recv) = mesh::channel();
    (
        GenerationId::new(
            [0x11; 16],
            GenerationIdRuntimeDeps {
                gm,
                generation_id_recv,
                notify_interrupt: lines.new_line(5, "genid").unwrap(),
            },
        ),
        send,
        notifications,
    )
}

fn poll(device: &mut GenerationId) {
    device.poll(&mut Context::from_waker(std::task::Waker::noop()));
}

fn memory(notifications: &Notifications) -> [u8; 4096] {
    let mut bytes = [0; 4096];
    notifications.gm.read_at(0, &mut bytes).unwrap();
    bytes
}

// Test: Program the pointer halves in either order and reset after receiving a new ID.
// Expected: Only complete pointers write exactly 16 bytes, programming/reset never pulse, and reset retains the latest ID while forgetting both halves.
#[test]
fn pointer_programming_and_reset_preserve_memory_boundaries() {
    for high_first in [false, true] {
        let (mut device, send, notifications) = fixture();
        assert_eq!(memory(&notifications), [0xa5; 4096]);
        if high_first {
            device.write_generation_id_high(0);
        } else {
            device.write_generation_id_low(128);
        }
        assert_eq!(memory(&notifications), [0xa5; 4096]);
        if high_first {
            device.write_generation_id_low(128);
        } else {
            device.write_generation_id_high(0);
        }
        let mut expected = [0xa5; 4096];
        expected[128..144].fill(0x11);
        assert_eq!(memory(&notifications), expected);
        assert!(notifications.events.lock().is_empty());
        send.send([0x22; 16]);
        poll(&mut device);
        expected[128..144].fill(0x22);
        assert_eq!(memory(&notifications), expected);
        notifications.events.lock().clear();
        device.reset();
        device.write_generation_id_low(256);
        assert_eq!(memory(&notifications), expected);
        device.write_generation_id_high(0);
        expected[256..272].fill(0x22);
        assert_eq!(memory(&notifications), expected);
        assert!(notifications.events.lock().is_empty());
    }
}

// Test: Queue several IDs, drain them, then close the input and poll repeatedly.
// Expected: Each queued value is visible before its rising/falling pulse, in order, and neither idle nor closed polling emits extra events.
#[test]
fn queued_updates_write_before_each_notification_and_drain_before_close() {
    let (mut device, send, notifications) = fixture();
    device.write_generation_id_high(0);
    device.write_generation_id_low(128);
    poll(&mut device);
    assert!(notifications.events.lock().is_empty());
    for marker in [0x81, 0x00, 0xff] {
        send.send([marker; 16]);
    }
    drop(send);
    poll(&mut device);
    assert_eq!(
        *notifications.events.lock(),
        [0x81, 0x00, 0xff]
            .into_iter()
            .flat_map(|marker| [(23, true, [marker; 16]), (23, false, [marker; 16])])
            .collect::<Vec<_>>()
    );
    let mut expected = [0xa5; 4096];
    expected[128..144].fill(0xff);
    assert_eq!(memory(&notifications), expected);
    poll(&mut device);
    assert_eq!(notifications.events.lock().len(), 6);
}

// Test: Receive IDs before pointer completion and while its high half points outside guest RAM, then repair the pointer.
// Expected: Updates still notify without corrupting mapped RAM, and completing a valid pointer publishes the latest ID without another pulse.
#[test]
fn missing_and_unmapped_pointers_recover_with_latest_id() {
    let (mut device, send, notifications) = fixture();
    send.send([0x33; 16]);
    poll(&mut device);
    assert_eq!(memory(&notifications), [0xa5; 4096]);
    device.write_generation_id_low(128);
    device.write_generation_id_high(1);
    send.send([0x44; 16]);
    poll(&mut device);
    assert_eq!(memory(&notifications), [0xa5; 4096]);
    assert_eq!(
        *notifications.events.lock(),
        [
            (23, true, [0xa5; 16]),
            (23, false, [0xa5; 16]),
            (23, true, [0xa5; 16]),
            (23, false, [0xa5; 16])
        ]
    );
    device.write_generation_id_high(0);
    let mut expected = [0xa5; 4096];
    expected[128..144].fill(0x44);
    assert_eq!(memory(&notifications), expected);
    assert_eq!(notifications.events.lock().len(), 4);
}

// Test: Save with only the low pointer half set, mutate ID/pointer/memory, and restore.
// Expected: Restore itself neither writes nor notifies; completing the restored pointer publishes the saved ID at the saved location.
#[test]
fn restoring_partial_pointer_and_id_has_no_unsolicited_side_effects() {
    let (mut device, send, notifications) = fixture();
    send.send([0x55; 16]);
    poll(&mut device);
    device.write_generation_id_low(128);
    let saved = device.save().unwrap();
    device.write_generation_id_high(0);
    send.send([0x66; 16]);
    poll(&mut device);
    device.reset();
    notifications.gm.write_at(0, &[0xa5; 4096]).unwrap();
    notifications.events.lock().clear();
    device.restore(saved).unwrap();
    assert_eq!(memory(&notifications), [0xa5; 4096]);
    assert!(notifications.events.lock().is_empty());
    device.write_generation_id_high(0);
    let mut expected = [0xa5; 4096];
    expected[128..144].fill(0x55);
    assert_eq!(memory(&notifications), expected);
    assert!(notifications.events.lock().is_empty());
}

// Test: Invoke the public force-update command with false, malformed and true values.
// Expected: Rejected/no-op commands leave guest bytes and IRQs unchanged; a true command writes its generated ID before one pulse and retains it across reset.
#[test]
fn force_update_command_publishes_before_interrupt_without_inspect_oracle() {
    let (mut device, _send, notifications) = fixture();
    device.write_generation_id_low(128);
    device.write_generation_id_high(0);
    let before = memory(&notifications);
    for value in ["false", "not-a-boolean"] {
        // Inspect is only the command transport; its returned value/state is not an oracle.
        drop(inspect::update("force_update", value, &mut device));
        assert_eq!(memory(&notifications), before);
        assert!(notifications.events.lock().is_empty());
    }
    drop(inspect::update("force_update", "true", &mut device));
    let bytes = memory(&notifications);
    let generated: [u8; 16] = bytes[128..144].try_into().unwrap();
    assert_eq!(&bytes[..128], &before[..128]);
    assert_eq!(&bytes[144..], &before[144..]);
    assert_eq!(
        *notifications.events.lock(),
        [(23, true, generated), (23, false, generated)]
    );
    device.reset();
    device.write_generation_id_low(256);
    assert_eq!(memory(&notifications), bytes);
    device.write_generation_id_high(0);
    let mut expected = bytes;
    expected[256..272].copy_from_slice(&generated);
    assert_eq!(memory(&notifications), expected);
    assert_eq!(notifications.events.lock().len(), 2);
}

// Test: Publish a nonuniform ID at zero, an unaligned address, and the RAM end.
// Expected: All sixteen bytes retain their order, surrounding RAM is unchanged,
//       and moving the pointer republishes the ID without another interrupt.
#[test]
fn publication_preserves_byte_order_at_memory_boundaries() {
    let id = [
        0x00, 0x13, 0x27, 0x3b, 0x4f, 0x53, 0x67, 0x7b, 0x8f, 0x93, 0xa7, 0xbb, 0xcf, 0xd3, 0xe7,
        0xff,
    ];
    for address in [0, 129, 4080] {
        let (mut device, send, notifications) = fixture();
        device.write_generation_id_high(0);
        device.write_generation_id_low(address);
        send.send(id);
        poll(&mut device);

        let mut expected = [0xa5; 4096];
        expected[address as usize..address as usize + 16].copy_from_slice(&id);
        assert_eq!(memory(&notifications), expected);
        let at_notification: [u8; 16] = expected[128..144].try_into().unwrap();
        assert_eq!(
            *notifications.events.lock(),
            [(23, true, at_notification), (23, false, at_notification)]
        );

        device.write_generation_id_low(512);
        expected[512..528].copy_from_slice(&id);
        assert_eq!(memory(&notifications), expected);
        assert_eq!(notifications.events.lock().len(), 2);
    }
}

// Test: Reset a programmed device and then program the high half first.
// Expected: Reset forgets the old low half, and only the completed new pointer
//       publishes the retained ID; neither reset nor programming notifies.
#[test]
fn reset_forgets_low_half_before_high_first_reprogramming() {
    let (mut device, send, notifications) = fixture();
    device.write_generation_id_low(128);
    device.write_generation_id_high(0);
    send.send([0x72; 16]);
    poll(&mut device);
    notifications.events.lock().clear();
    let mut expected = [0xa5; 4096];
    expected[128..144].fill(0x72);
    assert_eq!(memory(&notifications), expected);

    device.reset();
    notifications.gm.write_at(128, &[0xa5; 16]).unwrap();
    device.write_generation_id_high(0);
    assert_eq!(memory(&notifications), [0xa5; 4096]);
    assert!(notifications.events.lock().is_empty());

    device.write_generation_id_low(256);
    let mut expected = [0xa5; 4096];
    expected[256..272].fill(0x72);
    assert_eq!(memory(&notifications), expected);
    assert!(notifications.events.lock().is_empty());
}

// Test: Restore absent, low-only, high-only and complete pointers into fresh RAM.
// Expected: Restore has no memory or IRQ effects; each saved half, including
//       a zero high half, controls when the literal saved ID becomes visible.
#[test]
fn fresh_restore_preserves_each_pointer_completeness_state() {
    let id = [
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    for (low_set, high_set) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut source, send, _) = fixture();
        send.send(id);
        poll(&mut source);
        if low_set {
            source.write_generation_id_low(128);
        }
        if high_set {
            source.write_generation_id_high(0);
        }
        let saved = source.save().unwrap();
        let (mut restored, _send, notifications) = fixture();
        restored.restore(saved).unwrap();
        assert_eq!(memory(&notifications), [0xa5; 4096]);
        assert!(notifications.events.lock().is_empty());

        let mut expected = [0xa5; 4096];
        if high_set {
            restored.write_generation_id_low(128);
        } else {
            restored.write_generation_id_high(0);
        }
        if low_set || high_set {
            expected[128..144].copy_from_slice(&id);
        }
        assert_eq!(memory(&notifications), expected);

        restored.write_generation_id_low(128);
        restored.write_generation_id_high(0);
        expected[128..144].copy_from_slice(&id);
        assert_eq!(memory(&notifications), expected);
        assert!(notifications.events.lock().is_empty());
    }
}

// Test: Restore a snapshot into a reset destination with an already queued ID.
// Expected: Restore neither consumes the queue nor writes RAM; subsequent polls
//       retain each device's own memory, receiver and interrupt target.
#[test]
fn restore_keeps_destination_runtime_and_queued_notification() {
    let (mut source, source_send, source_notifications) = fixture();
    source.write_generation_id_low(128);
    source.write_generation_id_high(0);
    source_send.send([0x35; 16]);
    poll(&mut source);
    let saved = source.save().unwrap();
    source_notifications.events.lock().clear();
    source_send.send([0x46; 16]);

    let (mut destination, destination_send, notifications) = fixture();
    destination.write_generation_id_low(256);
    destination.write_generation_id_high(0);
    destination.reset();
    notifications.gm.write_at(0, &[0xa5; 4096]).unwrap();
    destination_send.send([0x57; 16]);
    destination.restore(saved).unwrap();
    assert_eq!(memory(&notifications), [0xa5; 4096]);
    assert!(notifications.events.lock().is_empty());

    poll(&mut destination);
    let mut expected_destination = [0xa5; 4096];
    expected_destination[128..144].fill(0x57);
    assert_eq!(memory(&notifications), expected_destination);
    assert_eq!(
        *notifications.events.lock(),
        [(23, true, [0x57; 16]), (23, false, [0x57; 16])]
    );
    let mut expected_source = [0xa5; 4096];
    expected_source[128..144].fill(0x35);
    assert_eq!(memory(&source_notifications), expected_source);
    assert!(source_notifications.events.lock().is_empty());

    poll(&mut source);
    expected_source[128..144].fill(0x46);
    assert_eq!(memory(&source_notifications), expected_source);
    assert_eq!(
        *source_notifications.events.lock(),
        [(23, true, [0x46; 16]), (23, false, [0x46; 16])]
    );
    assert_eq!(memory(&notifications), expected_destination);
    assert_eq!(notifications.events.lock().len(), 2);
}

// Test: Poll an empty receiver with a counting waker, then send and close it.
// Expected: Both transitions wake the registered consumer synchronously;
//       only the received ID writes guest RAM and emits one complete IRQ pulse.
#[test]
fn pending_poll_registers_waker_for_update_and_close() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    struct WakeCount(AtomicUsize);

    impl std::task::Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let (mut device, send, notifications) = fixture();
    device.write_generation_id_low(128);
    device.write_generation_id_high(0);
    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = std::task::Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    device.poll(&mut cx);
    assert!(notifications.events.lock().is_empty());

    send.send([0x83; 16]);
    assert!(wakes.0.load(Ordering::SeqCst) > 0);
    device.poll(&mut cx);
    let mut expected = [0xa5; 4096];
    expected[128..144].fill(0x83);
    assert_eq!(memory(&notifications), expected);
    assert_eq!(
        *notifications.events.lock(),
        [(23, true, [0x83; 16]), (23, false, [0x83; 16])]
    );

    wakes.0.store(0, Ordering::SeqCst);
    drop(send);
    assert!(wakes.0.load(Ordering::SeqCst) > 0);
    device.poll(&mut cx);
    assert_eq!(memory(&notifications), expected);
    assert_eq!(notifications.events.lock().len(), 2);
}
