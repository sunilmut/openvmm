// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests partition attachment, VTL0 alias mapping, failure rollback,
//! device-memory support, and host-access faults.

// UNSAFETY: Implementing the partition's unsafe mapping API as a recording
// fixture. The fixture never dereferences or retains the supplied VA pointer.
#![expect(unsafe_code)]

use super::PAGE;
use super::manager;
use crate::GuestMemoryBuilder;
use crate::PartitionAttachError;
use crate::RamBackingRequest;
use crate::RamVisibility;
use guestmem::MemoryMapper;
use hvdef::Vtl;
use memory_range::MemoryRange;
use pal_async::async_test;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use test_with_tracing::test;
use virt::PartitionHostAccess;
use virt::PartitionMemoryMap;

const ALIAS_OFFSET: u64 = 0x10_0000;
const TWO_PAGES: u64 = 2 * PAGE;
const DEVICE_FILL: u8 = 0x5a;
const RAM_MARKER_A: u8 = 0x33;
const DENIED_WRITE_BYTE: u8 = 0x11;
const RAM_MARKER_B: u8 = 0x58;
const GRANTED_DEVICE_FILL: u8 = 0x63;
const GRANTED_WRITE_BYTE: u8 = 0x25;
const UNALIGNED_OFFSET: u64 = 7;

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Map(u64, usize, bool, bool),
    Unmap(u64, u64),
    Prefetch(u64, u64),
    Pin(u64, u64),
}

#[derive(Default)]
struct Partition {
    events: Mutex<Vec<Event>>,
    fail_map: AtomicBool,
    fail_pin: AtomicBool,
    fail_prefetch: AtomicBool,
}

impl PartitionMemoryMap for Partition {
    unsafe fn map_range(
        &self,
        _data: *mut u8,
        size: usize,
        addr: u64,
        writable: bool,
        exec: bool,
    ) -> anyhow::Result<()> {
        self.events
            .lock()
            .push(Event::Map(addr, size, writable, exec));
        anyhow::ensure!(
            !self.fail_map.load(Ordering::SeqCst),
            "injected map failure"
        );
        Ok(())
    }

    fn unmap_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
        self.events.lock().push(Event::Unmap(addr, size));
        Ok(())
    }

    fn prefetch_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
        self.events.lock().push(Event::Prefetch(addr, size));
        anyhow::ensure!(
            !self.fail_prefetch.load(Ordering::SeqCst),
            "injected prefetch failure"
        );
        Ok(())
    }

    fn pin_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
        self.events.lock().push(Event::Pin(addr, size));
        anyhow::ensure!(
            !self.fail_pin.load(Ordering::SeqCst),
            "injected pin failure"
        );
        Ok(())
    }
}

async fn pinned_prefetched_manager(alias: Option<u64>, pages: u64) -> crate::GuestMemoryManager {
    GuestMemoryBuilder::new()
        .vtl0_alias_map(alias)
        .pin_mappings(true)
        .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..pages * PAGE)]).prefetch(true))
        .build((pages + 1) * PAGE)
        .await
        .unwrap()
}

fn filled_device_region(
    manager: &crate::GuestMemoryManager,
    name: &str,
    byte: u8,
) -> Box<dyn guestmem::MappableGuestMemory> {
    let (control, region) = manager
        .device_memory_mapper()
        .new_region(PAGE as usize, name.into())
        .unwrap();
    let file = super::backing(&vec![byte; PAGE as usize]);
    region.map(0, &file, 0, PAGE as usize, true).unwrap();
    control
}

fn expected_view_events(base: u64, size: u64) -> [Event; 3] {
    [
        Event::Map(base, size as usize, true, true),
        Event::Prefetch(base, size),
        Event::Pin(base, size),
    ]
}

// Test: Attach a pinned, prefetched VTL2 partition with a VTL0 alias map.
// Expected: Both guest address views map with prefetch and pin requests, and
//       visibility changes update both.
#[async_test]
async fn alias_partition_receives_mapping_policy_and_visibility_changes() {
    let mut manager = pinned_prefetched_manager(Some(ALIAS_OFFSET), 2).await;
    let target = Arc::new(Partition::default());
    let part: Arc<dyn PartitionMemoryMap> = target.clone();
    manager
        .attach_partition(Vtl::Vtl2, &part, None, None, true)
        .await
        .unwrap();
    let expected: Vec<_> = expected_view_events(ALIAS_OFFSET, TWO_PAGES)
        .into_iter()
        .chain(expected_view_events(0, TWO_PAGES))
        .collect();
    assert_eq!(*target.events.lock(), expected);
    target.events.lock().clear();
    let vis = manager.ram_visibility_control();
    vis.set_ram_visibility(MemoryRange::new(0..TWO_PAGES), RamVisibility::ReadOnly)
        .await
        .unwrap();
    let ev = target.events.lock();
    assert!(ev.contains(&Event::Map(ALIAS_OFFSET, TWO_PAGES as usize, false, true)));
    assert!(ev.contains(&Event::Map(0, TWO_PAGES as usize, false, true)));
}

// Test: Inject partition map and pin failures during attachment.
// Expected: Both failures return PartitionMapper errors and unmap rolled-back
//       ranges.
#[async_test]
async fn partition_map_and_pin_failures_roll_back_attachment() {
    for pin_failure in [false, true] {
        let mut manager = pinned_prefetched_manager(None, 1).await;
        let target = Arc::new(Partition::default());
        target.fail_map.store(!pin_failure, Ordering::SeqCst);
        target.fail_pin.store(pin_failure, Ordering::SeqCst);
        let part: Arc<dyn PartitionMemoryMap> = target.clone();
        let err = manager
            .attach_partition(Vtl::Vtl0, &part, None, None, true)
            .await;
        assert!(matches!(err, Err(PartitionAttachError::PartitionMapper(_))));
        assert!(target.events.lock().contains(&Event::Unmap(0, 2 * PAGE)));
        if pin_failure {
            assert!(target.events.lock().contains(&Event::Unmap(0, PAGE)));
        }
    }
}

// Test: Retry attachment with advisory prefetch failure enabled, then drop the
//       partition and toggle visibility.
// Expected: Advisory prefetch failure does not fail attach, and dropping the
//       partition leaves visibility updates working.
#[async_test]
async fn partition_prefetch_failure_is_advisory_and_drop_detaches_cleanly() {
    let mut manager = pinned_prefetched_manager(None, 1).await;
    let target = Arc::new(Partition::default());
    target.fail_prefetch.store(true, Ordering::SeqCst);
    let part: Arc<dyn PartitionMemoryMap> = target.clone();
    manager
        .attach_partition(Vtl::Vtl0, &part, None, None, true)
        .await
        .unwrap();
    assert_eq!(*target.events.lock(), expected_view_events(0, PAGE));
    drop((part, target));
    let vis = manager.ram_visibility_control();
    let ram = MemoryRange::new(0..PAGE);
    for mode in [RamVisibility::Unmapped, RamVisibility::ReadWrite] {
        vis.set_ram_visibility(ram, mode).await.unwrap();
    }
}

// Test: Attach a partition with supports_device_memory=false and attempt to
//       map a device region.
// Expected: Mapping the device region fails without disturbing existing RAM.
#[async_test]
async fn partition_without_device_memory_support_rejects_device_regions() {
    let mut manager = manager(vec![MemoryRange::new(0..PAGE)], 4 * PAGE).await;
    let part: Arc<dyn PartitionMemoryMap> = Arc::new(Partition::default());
    manager
        .attach_partition(Vtl::Vtl0, &part, None, None, false)
        .await
        .unwrap();
    let mut control = filled_device_region(&manager, "no-dev", DEVICE_FILL);
    assert!(control.map_to_guest(2 * PAGE, true).is_err());
    let gm = manager.client().guest_memory().await.unwrap();
    assert!(gm.read_at(2 * PAGE, &mut [0]).is_err());
    gm.write_at(0, &[RAM_MARKER_A]).unwrap();
    assert_eq!(super::read_byte(&gm, 0), RAM_MARKER_A);
}

#[derive(Default)]
struct DeniedHostAccess(Mutex<Vec<(u64, u64, bool)>>);

impl PartitionHostAccess for DeniedHostAccess {
    fn acquire_host_access(&self, addr: u64, size: u64, write: bool) -> anyhow::Result<()> {
        self.0.lock().push((addr, size, write));
        anyhow::bail!("injected host-access denial")
    }
}

// Test: Attach a host-access provider, access an unbacked page, then drop the
//       provider and retry.
// Expected: Requests are page-aligned with exact permissions, denials reach
//       the caller, and drop does not dangle.
#[async_test]
async fn host_access_denials_are_aligned_and_do_not_affect_valid_ram() {
    let mut manager = manager(vec![MemoryRange::new(0..PAGE)], 3 * PAGE).await;
    let part: Arc<dyn PartitionMemoryMap> = Arc::new(Partition::default());
    let access = Arc::new(DeniedHostAccess::default());
    manager
        .attach_partition(Vtl::Vtl0, &part, None, Some(access.clone()), true)
        .await
        .unwrap();
    let gm = manager.client().guest_memory().await.unwrap();
    assert!(gm.read_at(PAGE + UNALIGNED_OFFSET, &mut [0]).is_err());
    assert!(
        gm.write_at(PAGE + UNALIGNED_OFFSET, &[DENIED_WRITE_BYTE])
            .is_err()
    );
    assert_eq!(*access.0.lock(), [(PAGE, PAGE, false), (PAGE, PAGE, true)]);
    gm.write_at(0, &[RAM_MARKER_B]).unwrap();
    assert_eq!(super::read_byte(&gm, 0), RAM_MARKER_B);
    drop(access);
    assert!(gm.read_at(PAGE + UNALIGNED_OFFSET, &mut [0]).is_err());
}

struct GrantHostAccess {
    control: Mutex<Box<dyn guestmem::MappableGuestMemory>>,
    requests: Mutex<Vec<(u64, u64, bool)>>,
}

impl PartitionHostAccess for GrantHostAccess {
    fn acquire_host_access(&self, addr: u64, size: u64, write: bool) -> anyhow::Result<()> {
        self.requests.lock().push((addr, size, write));
        self.control.lock().map_to_guest(addr, true)?;
        Ok(())
    }
}

// Test: Grant access to an initially absent page in the host-access callback
//       via a prepared device mapping.
// Expected: The faulting read retries successfully and later accesses use the
//       granted mapping without re-faulting.
#[async_test]
async fn host_access_grant_retries_the_original_read() {
    let mut manager = manager(vec![MemoryRange::new(0..PAGE)], 3 * PAGE).await;
    let control = filled_device_region(&manager, "on-demand", GRANTED_DEVICE_FILL);
    let access = Arc::new(GrantHostAccess {
        control: Mutex::new(control),
        requests: Mutex::new(Vec::new()),
    });
    let part: Arc<dyn PartitionMemoryMap> = Arc::new(Partition::default());
    manager
        .attach_partition(Vtl::Vtl0, &part, None, Some(access.clone()), true)
        .await
        .unwrap();
    let gm = manager.client().guest_memory().await.unwrap();
    assert_eq!(
        super::read_byte(&gm, PAGE + UNALIGNED_OFFSET),
        GRANTED_DEVICE_FILL
    );
    gm.write_at(PAGE + UNALIGNED_OFFSET, &[GRANTED_WRITE_BYTE])
        .unwrap();
    assert_eq!(
        super::read_byte(&gm, PAGE + UNALIGNED_OFFSET),
        GRANTED_WRITE_BYTE
    );
    assert_eq!(*access.requests.lock(), [(PAGE, PAGE, false)]);
}
