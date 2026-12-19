// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests dynamic RAM window control, state transitions, page-lock
//! backpressure, reset, and failure watching.

use super::PAGE;
use crate::GuestMemoryBuilder;
use crate::GuestMemoryManager;
use crate::RamBackingRequest;
use futures::FutureExt;
use guestmem::AccessType;
use memory_range::MemoryRange;
use pal_async::async_test;
use test_with_tracing::test;
use vmcore::ram_control::RamControl;
use vmcore::ram_control::RamError;
use vmcore::ram_control::RamState;

const PLUG_GRANULE: u64 = 2 * PAGE;
const WINDOW_BLOCK: u64 = 4 * PAGE;
const BOOT_RANGE: MemoryRange = MemoryRange::new(0..2 * WINDOW_BLOCK);
const WINDOW_RANGE: MemoryRange = MemoryRange::new(2 * WINDOW_BLOCK..4 * WINDOW_BLOCK);

async fn dynamic_ram_manager() -> GuestMemoryManager {
    GuestMemoryBuilder::new()
        .add_backing(RamBackingRequest::new(vec![BOOT_RANGE, WINDOW_RANGE]))
        .ram_reclaim(PLUG_GRANULE, vec![WINDOW_RANGE])
        .build(WINDOW_RANGE.end())
        .await
        .unwrap()
}

async fn open_window() -> (GuestMemoryManager, impl RamControl) {
    let manager = dynamic_ram_manager().await;
    let window = manager
        .dynamic_ram()
        .unwrap()
        .window_control(WINDOW_RANGE, WINDOW_BLOCK)
        .unwrap();
    (manager, window)
}

fn is_invalid_range<T>(res: Result<T, RamError>) -> bool {
    matches!(res, Err(RamError::InvalidRange))
}

// Test: Construct window controls with invalid block sizes or misaligned
//       ranges.
// Expected: window_control rejects invalid configs with RamError::InvalidRange
//       and exposes exact metadata for a valid window.
#[async_test]
async fn window_control_validates_configuration_and_metadata() {
    let manager = dynamic_ram_manager().await;
    let client = manager.dynamic_ram().unwrap();
    assert_eq!(client.plug_granule(), PLUG_GRANULE);
    let misaligned = MemoryRange::new(WINDOW_RANGE.start() + PAGE..WINDOW_RANGE.end());
    for (range, block) in [
        (WINDOW_RANGE, 0),
        (WINDOW_RANGE, PLUG_GRANULE + PAGE),
        (misaligned, WINDOW_BLOCK),
    ] {
        assert!(is_invalid_range(client.window_control(range, block)));
    }
    let w = client.window_control(WINDOW_RANGE, WINDOW_BLOCK).unwrap();
    assert_eq!(w.base(), WINDOW_RANGE.start());
    assert_eq!(
        (w.size(), w.block_size()),
        (WINDOW_RANGE.len(), WINDOW_BLOCK)
    );
}

// Test: Pass empty, misaligned, out-of-bounds, and overflowing ranges to
//       RamControl methods.
// Expected: plug, unplug, and state all return RamError::InvalidRange.
#[async_test]
async fn window_control_rejects_invalid_subranges() {
    let (_manager, w) = open_window().await;
    let cases = [
        (WINDOW_RANGE.start(), 0),
        (WINDOW_RANGE.start() + PAGE, WINDOW_BLOCK),
        (BOOT_RANGE.start(), WINDOW_BLOCK),
        (WINDOW_RANGE.end(), WINDOW_BLOCK),
        (u64::MAX - WINDOW_BLOCK + 1, WINDOW_BLOCK),
    ];
    for (addr, len) in cases {
        assert!(is_invalid_range(w.plug(addr, len).await));
        assert!(is_invalid_range(w.unplug(addr, len).await));
        assert!(is_invalid_range(w.state(addr, len).await));
    }
}

// Test: Plug window blocks one at a time and test duplicate plug/unplug state
//       errors.
// Expected: State progresses Unplugged -> Mixed -> Plugged with exact
//       plugged_size; redundant plug/unplug returns RamError::WrongState.
#[async_test]
async fn window_control_plug_and_wrong_state_transitions() {
    let (_manager, w) = open_window().await;
    let (base, second, len) = (
        WINDOW_RANGE.start(),
        WINDOW_RANGE.start() + WINDOW_BLOCK,
        WINDOW_RANGE.len(),
    );
    assert_eq!(w.state(base, len).await.unwrap(), RamState::Unplugged);
    assert!(matches!(
        w.unplug(base, WINDOW_BLOCK).await,
        Err(RamError::WrongState)
    ));
    w.plug(base, WINDOW_BLOCK).await.unwrap();
    assert_eq!(w.state(base, len).await.unwrap(), RamState::Mixed);
    assert_eq!(w.plugged_size().await.unwrap(), WINDOW_BLOCK);
    assert!(matches!(
        w.plug(base, WINDOW_BLOCK).await,
        Err(RamError::WrongState)
    ));
    w.plug(second, WINDOW_BLOCK).await.unwrap();
    assert_eq!(w.state(base, len).await.unwrap(), RamState::Plugged);
}

// Test: Unplug one block from a fully plugged window, then call unplug_all.
// Expected: Single-block unplug leaves the peer plugged, and unplug_all clears
//       the window.
#[async_test]
async fn window_control_unplug_and_unplug_all_clear_window() {
    let (_manager, w) = open_window().await;
    let base = WINDOW_RANGE.start();
    w.plug(base, WINDOW_RANGE.len()).await.unwrap();
    w.unplug(base, WINDOW_BLOCK).await.unwrap();
    assert_eq!(w.plugged_size().await.unwrap(), WINDOW_BLOCK);
    w.unplug_all().await.unwrap();
    assert_eq!(w.plugged_size().await.unwrap(), 0);
    let state = w.state(base, WINDOW_RANGE.len()).await.unwrap();
    assert_eq!(state, RamState::Unplugged);
}

// Test: Hold a guest page lock on a plugged dynamic RAM block and try unplug.
// Expected: unplug and unplug_all return RamError::Busy without losing data,
//       then succeed after drop.
#[async_test]
async fn window_control_unplug_returns_busy_while_page_is_locked() {
    const PAYLOAD: [u8; 4] = [0x42, 0x91, 0x17, 0xe8];
    let (manager, w) = open_window().await;
    let gm = manager.client().guest_memory().await.unwrap();
    let base = WINDOW_RANGE.start();
    w.plug(base, WINDOW_BLOCK).await.unwrap();
    gm.write_at(base, &PAYLOAD).unwrap();
    let lock = gm.lock_user_gpns(AccessType::Read, &[base / PAGE]).unwrap();
    assert!(matches!(
        w.unplug(base, WINDOW_BLOCK).await,
        Err(RamError::Busy)
    ));
    assert!(matches!(w.unplug_all().await, Err(RamError::Busy)));
    let mut actual = [0; 4];
    gm.read_at(base, &mut actual).unwrap();
    assert_eq!(actual, PAYLOAD);
    drop(lock);
    w.unplug(base, WINDOW_BLOCK).await.unwrap();
    assert_eq!(w.plugged_size().await.unwrap(), 0);
}

// Test: Plug window RAM, unplug part of boot RAM, and call reset_dynamic_ram.
// Expected: Reset restores unplugged boot RAM, clears plugged window RAM, and
//       preserves untouched boot bytes.
#[async_test]
async fn dynamic_ram_reset_restores_initial_plug_state() {
    const BOOT_BYTE: u8 = 0x5d;
    let manager = dynamic_ram_manager().await;
    let gm = manager.client().guest_memory().await.unwrap();
    let c = manager.dynamic_ram().unwrap();
    gm.write_at(BOOT_RANGE.start(), &[BOOT_BYTE]).unwrap();
    let (boot_hi, win_lo) = (BOOT_RANGE.start() + WINDOW_BLOCK, WINDOW_RANGE.start());
    c.unplug(boot_hi, WINDOW_BLOCK).await.unwrap();
    c.plug(win_lo, WINDOW_BLOCK).await.unwrap();
    manager.reset_dynamic_ram().await.unwrap();
    let boot_sz = c
        .plugged_size(BOOT_RANGE.start(), BOOT_RANGE.len())
        .await
        .unwrap();
    let win_sz = c.plugged_size(win_lo, WINDOW_RANGE.len()).await.unwrap();
    assert_eq!((boot_sz, win_sz), (BOOT_RANGE.len(), 0));
    assert_eq!(super::read_byte(&gm, BOOT_RANGE.start()), BOOT_BYTE);
}

// Test: Register a failure watcher on a healthy dynamic RAM client and drop
//       the owning manager.
// Expected: No failure arrives while healthy, and the channel closes cleanly
//       when the manager drops.
#[async_test]
async fn dynamic_ram_failure_watcher_closes_when_manager_drops() {
    let manager = dynamic_ram_manager().await;
    let client = manager.dynamic_ram().unwrap().clone();
    let mut failures = client.watch_failure().await.unwrap();
    assert!(failures.recv().now_or_never().is_none());
    drop((client, manager));
    assert!(failures.recv().await.is_err());
}
