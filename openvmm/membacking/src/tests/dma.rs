// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests public DMA mapper registration, replay, unmap error handling, and
//! locking restrictions.

// UNSAFETY: Implementing the DMA callback as a recorder; no supplied VA pointer
// is dereferenced, retained, or used to program hardware.
#![expect(unsafe_code)]

use super::PAGE;
use super::backing;
use super::manager;
use super::read_byte;
use crate::DmaMapRequest;
use crate::DmaTarget;
use crate::GuestMemoryBuilder;
use crate::MappingType;
use crate::RamBackingRequest;
use crate::RamVisibility;
use guestmem::MemoryMapper;
use memory_range::MemoryRange;
use pal_async::async_test;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use test_with_tracing::test;

const DEVICE_BYTE: u8 = 0x6d;

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Map(MemoryRange, u64, bool, MappingType, bool),
    Unmap(MemoryRange),
}

#[derive(Default)]
struct Target {
    events: Mutex<Vec<Event>>,
    fail_device_map: AtomicBool,
    fail_unmap: AtomicBool,
}

impl DmaTarget for Target {
    unsafe fn map_dma(&self, request: DmaMapRequest<'_>) -> anyhow::Result<()> {
        self.events.lock().push(Event::Map(
            request.range,
            request.file_offset,
            request.writable,
            request.mapping_type,
            request.mappable.is_some(),
        ));
        anyhow::ensure!(
            request.mapping_type != MappingType::Device
                || !self.fail_device_map.load(Ordering::SeqCst),
            "injected device DMA mapping failure"
        );
        Ok(())
    }

    fn unmap_dma(&self, range: MemoryRange) -> anyhow::Result<()> {
        self.events.lock().push(Event::Unmap(range));
        anyhow::ensure!(
            !self.fail_unmap.load(Ordering::SeqCst),
            "injected DMA unmap failure"
        );
        Ok(())
    }
}

// Test: Register a DMA consumer and unregister it after initial RAM replay.
// Expected: Initial RAM is replayed with backing metadata and unregister
//       removes the RAM mapping.
#[async_test]
async fn public_dma_client_replays_ram_and_cleans_up_on_drop() {
    let manager = manager(vec![MemoryRange::new(0..PAGE)], 6 * PAGE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    let target = Arc::new(Target::default());
    let client = manager.dma_mapper_client().unwrap();
    let handle = client.add_dma_mapper(target.clone(), true).await.unwrap();
    let ram = MemoryRange::new(0..PAGE);
    assert_eq!(
        *target.events.lock(),
        [Event::Map(ram, 0, true, MappingType::Ram, true)]
    );
    target.events.lock().clear();
    drop(handle);
    let vis = manager.ram_visibility_control();
    vis.set_ram_visibility(ram, RamVisibility::ReadOnly)
        .await
        .unwrap();
    assert_eq!(*target.events.lock(), [Event::Unmap(ram)]);
    assert_eq!(read_byte(&gm, 0), 0);
}

fn offset_device_region(
    manager: &crate::GuestMemoryManager,
    name: &str,
) -> Box<dyn guestmem::MappableGuestMemory> {
    let (control, region) = manager
        .device_memory_mapper()
        .new_region(PAGE as usize, name.into())
        .unwrap();
    let file = backing(&vec![DEVICE_BYTE; 2 * PAGE as usize]);
    region.map(0, &file, PAGE, PAGE as usize, true).unwrap();
    control
}

// Test: Map a device region while a DMA consumer is active and fail its DMA
//       unmap during teardown.
// Expected: Device mapping reaches DMA with offset/backing metadata; DMA unmap
//       failure still unmaps CPU access.
#[async_test]
async fn device_dma_unmap_failure_does_not_block_cpu_teardown() {
    let manager = manager(vec![MemoryRange::new(0..PAGE)], 6 * PAGE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    let target = Arc::new(Target::default());
    let client = manager.dma_mapper_client().unwrap();
    let _h = client.add_dma_mapper(target.clone(), true).await.unwrap();
    let mut control = offset_device_region(&manager, "dma-device");
    control.map_to_guest(3 * PAGE, true).unwrap();
    assert_eq!(read_byte(&gm, 3 * PAGE), DEVICE_BYTE);
    let dev = MemoryRange::new(3 * PAGE..4 * PAGE);
    let mapped = Event::Map(dev, PAGE, true, MappingType::Device, true);
    assert!(target.events.lock().contains(&mapped));
    target.fail_unmap.store(true, Ordering::SeqCst);
    control.unmap_from_guest();
    assert!(gm.read_at(3 * PAGE, &mut [0]).is_err());
    assert!(target.events.lock().contains(&Event::Unmap(dev)));
}

// IGNORED: MappingType::Device documents DMA mapping failures as non-fatal, but
// enabling a device region propagates the DMA error and rolls back CPU mapping.
//
// Test: Fail an optional peer-to-peer DMA map while enabling a device region.
// Expected: CPU access remains available despite the device DMA failure.
#[async_test]
#[ignore = "product regression: device DMA failure prevents CPU region mapping"]
async fn optional_device_dma_failure_does_not_prevent_cpu_mapping() {
    let manager = manager(vec![MemoryRange::new(0..PAGE)], 4 * PAGE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    let target = Arc::new(Target::default());
    let _handle = manager
        .dma_mapper_client()
        .unwrap()
        .add_dma_mapper(target.clone(), true)
        .await
        .unwrap();
    target.fail_device_map.store(true, Ordering::SeqCst);
    let (mut control, region) = manager
        .device_memory_mapper()
        .new_region(PAGE as usize, "optional-dma".into())
        .unwrap();
    let backing = backing(&vec![DEVICE_BYTE; PAGE as usize]);
    region.map(0, &backing, 0, PAGE as usize, true).unwrap();
    control.map_to_guest(2 * PAGE, true).unwrap();
    assert_eq!(read_byte(&gm, 2 * PAGE), DEVICE_BYTE);
    control.unmap_from_guest();
}

// Test: Register file-dependent and VA-only DMA consumers against private RAM.
// Expected: File-dependent registration fails without callbacks; VA-only
//       consumer maps and unmaps cleanly.
#[async_test]
async fn private_ram_rejects_file_only_dma_consumers() {
    let manager = GuestMemoryBuilder::new()
        .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..PAGE)]).private_memory(true))
        .build(2 * PAGE)
        .await
        .unwrap();
    let client = manager.dma_mapper_client().unwrap();
    let target = Arc::new(Target::default());
    let ram = MemoryRange::new(0..PAGE);
    assert!(client.add_dma_mapper(target.clone(), true).await.is_err());
    assert!(target.events.lock().is_empty());
    let handle = client.add_dma_mapper(target.clone(), false).await.unwrap();
    assert_eq!(
        *target.events.lock(),
        [Event::Map(ram, 0, true, MappingType::Ram, false)]
    );
    drop(handle);
    manager
        .ram_visibility_control()
        .set_ram_visibility(ram, RamVisibility::Unmapped)
        .await
        .unwrap();
    assert_eq!(target.events.lock().last(), Some(&Event::Unmap(ram)));
}

// Test: Build a guest memory manager with page locking disabled.
// Expected: dma_mapper_client returns None because I/O page-locking exports
//       are forbidden.
#[async_test]
async fn disabled_locking_withholds_dma_mapper_client() {
    let manager = GuestMemoryBuilder::new()
        .supports_locking(false)
        .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..PAGE)]))
        .build(2 * PAGE)
        .await
        .unwrap();
    assert!(manager.dma_mapper_client().is_none());
}
