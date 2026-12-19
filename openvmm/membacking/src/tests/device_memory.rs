// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests device-memory mappings, permissions, overlays, overlap rejection,
//! and view independence.

use super::PAGE;
use super::backing;
use super::manager;
use super::read_byte;
use crate::GuestMemoryBuilder;
use crate::Mappable;
use crate::RamBackingRequest;
use crate::RamVisibility;
use guestmem::MemoryMapper;
use memory_range::MemoryRange;
use pal_async::async_test;
use std::os::fd::AsFd;
use std::os::fd::AsRawFd;
use std::os::fd::OwnedFd;
use test_with_tracing::test;

const VGA_BASE: u64 = 0xa_0000;
const VGA_SIZE: usize = 0x2_0000;
const LEGACY_RAM_END: u64 = 0x10_0000;

const PAGE_FILLS: [u8; 3] = [0x11, 0x22, 0x33];
const WRITE_OVERRIDE_A: u8 = 0x77;
const WRITE_OVERRIDE_B: u8 = 0x88;
const REJECTED_WRITE_BYTE: u8 = 0xff;
const VGA_RAM_BYTE: u8 = 0x37;
const VGA_DEVICE_BYTE: u8 = 0x42;
const VGA_UPDATED_BYTE: u8 = 0x99;
const RETRY_VALID_BYTE: u8 = 0x68;
const FIRST_REGION_BYTE: u8 = 0x31;
const SECOND_REGION_BYTE: u8 = 0xa7;
const LIVE_RETRY_BYTE: u8 = 0x4e;
const ROLLBACK_PAGE_A: u8 = 0x28;
const ROLLBACK_PAGE_B: u8 = 0x9c;
const UNMAP_CACHE_BYTE: u8 = 0x49;
const SHARED_VIEW_FILLS: [u8; 2] = [0x2d, 0x93];
const SHARED_WRITE_BYTE: u8 = 0x76;
const SHARED_RAM_BYTE: u8 = 0x19;
const SHARED_RELOC_BYTE: u8 = 0xb8;

fn multi_page_backing(fills: &[u8]) -> Mappable {
    let data: Vec<_> = fills
        .iter()
        .copied()
        .flat_map(|byte| std::iter::repeat_n(byte, PAGE as usize))
        .collect();
    backing(&data)
}

fn read_only_clone(mappable: &Mappable) -> Mappable {
    let file =
        std::fs::File::open(format!("/proc/self/fd/{}", mappable.as_fd().as_raw_fd())).unwrap();
    Mappable::from(OwnedFd::from(file))
}

fn prepare_three_page_device(
    manager: &crate::GuestMemoryManager,
    file: &Mappable,
) -> (
    Box<dyn guestmem::MappableGuestMemory>,
    std::sync::Arc<dyn guestmem::MappedMemoryRegion>,
) {
    let (control, region) = manager
        .device_memory_mapper()
        .new_region(3 * PAGE as usize, "device".into())
        .unwrap();
    region.map(0, file, PAGE, PAGE as usize, true).unwrap();
    region
        .map(PAGE as usize, file, 0, PAGE as usize, false)
        .unwrap();
    (control, region)
}

// Test: Map device-file pages before and after placement with mixed
//       permissions.
// Expected: File offsets and per-page write permissions are honored for both
//       pre-mapped and late-mapped pages.
#[async_test]
async fn device_mappings_preserve_offsets_and_permissions() {
    let manager = manager(vec![MemoryRange::new(0..PAGE)], 16 * PAGE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    let file = multi_page_backing(&PAGE_FILLS);
    let (mut control, region) = prepare_three_page_device(&manager, &file);
    control.map_to_guest(2 * PAGE, true).unwrap();
    assert_eq!(read_byte(&gm, 2 * PAGE), PAGE_FILLS[1]);
    assert_eq!(read_byte(&gm, 3 * PAGE), PAGE_FILLS[0]);
    assert!(gm.write_at(3 * PAGE, &[REJECTED_WRITE_BYTE]).is_err());
    gm.write_at(2 * PAGE, &[WRITE_OVERRIDE_A]).unwrap();
    assert!(gm.read_at(4 * PAGE, &mut [0]).is_err());
    region
        .map(2 * PAGE as usize, &file, 2 * PAGE, PAGE as usize, true)
        .unwrap();
    assert_eq!(read_byte(&gm, 4 * PAGE), PAGE_FILLS[2]);
    control.unmap_from_guest();
}

fn filled_region(
    manager: &crate::GuestMemoryManager,
    name: &str,
    pages: usize,
    fill: u8,
) -> Box<dyn guestmem::MappableGuestMemory> {
    let len = pages * PAGE as usize;
    let (control, region) = manager
        .device_memory_mapper()
        .new_region(len, name.into())
        .unwrap();
    region
        .map(0, &backing(&vec![fill; len]), 0, len, true)
        .unwrap();
    control
}

fn shared_view_pair(
    manager: &crate::GuestMemoryManager,
    fills: [u8; 2],
) -> (
    Box<dyn guestmem::MappableGuestMemory>,
    Box<dyn guestmem::MappableGuestMemory>,
    Mappable,
    Vec<u8>,
) {
    let mapper = manager.device_memory_mapper();
    let (writer, wr) = mapper
        .new_region(PAGE as usize, "shared-writer".into())
        .unwrap();
    let (reader, rr) = mapper
        .new_region(PAGE as usize, "shared-reader".into())
        .unwrap();
    let data: Vec<_> = fills
        .into_iter()
        .flat_map(|b| std::iter::repeat_n(b, PAGE as usize))
        .collect();
    let file = backing(&data);
    for region in [&wr, &rr] {
        region.map(0, &file, PAGE, PAGE as usize, true).unwrap();
    }
    (writer, reader, file, data)
}

async fn legacy_vga_manager(
    ram_byte: u8,
    device_byte: u8,
) -> (
    crate::GuestMemoryManager,
    Box<dyn guestmem::MappableGuestMemory>,
) {
    let manager = GuestMemoryBuilder::new()
        .x86_legacy_support(true)
        .add_backing(RamBackingRequest::new(vec![MemoryRange::new(
            0..LEGACY_RAM_END,
        )]))
        .build(LEGACY_RAM_END)
        .await
        .unwrap();
    let gm = manager.client().guest_memory().await.unwrap();
    gm.write_at(VGA_BASE, &[ram_byte]).unwrap();
    let (mut control, region) = manager
        .device_memory_mapper()
        .new_region(VGA_SIZE, "vga".into())
        .unwrap();
    region
        .map(0, &backing(&vec![device_byte; VGA_SIZE]), 0, VGA_SIZE, true)
        .unwrap();
    control.map_to_guest(VGA_BASE, true).unwrap();
    (manager, control)
}

fn read_file_byte(file: Mappable, offset: u64) -> u8 {
    let mut byte = [0];
    let os_file = std::fs::File::from(OwnedFd::from(file));
    std::os::unix::fs::FileExt::read_exact_at(&os_file, &mut byte, offset).unwrap();
    byte[0]
}

// Test: Relocate a mapped device region read-only, remap writable, then unmap
//       its sub-pages.
// Expected: Old GPAs become inaccessible, permissions update on relocation,
//       writes hit the backing file, and unmap clears guest access.
#[async_test]
async fn device_relocation_and_unmap_preserve_backing_and_teardown() {
    let manager = manager(vec![MemoryRange::new(0..PAGE)], 16 * PAGE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    let file = multi_page_backing(&PAGE_FILLS);
    let (mut control, region) = prepare_three_page_device(&manager, &file);
    region
        .map(2 * PAGE as usize, &file, 2 * PAGE, PAGE as usize, true)
        .unwrap();
    control.map_to_guest(2 * PAGE, true).unwrap();
    gm.write_at(2 * PAGE, &[WRITE_OVERRIDE_A]).unwrap();
    control.map_to_guest(6 * PAGE, false).unwrap();
    assert!(
        gm.read_at(2 * PAGE, &mut [0]).is_err()
            && gm.write_at(6 * PAGE, &[REJECTED_WRITE_BYTE]).is_err()
    );
    assert_eq!(read_byte(&gm, 6 * PAGE), WRITE_OVERRIDE_A);
    assert_eq!(read_byte(&gm, 7 * PAGE), PAGE_FILLS[0]);
    assert_eq!(read_byte(&gm, 8 * PAGE), PAGE_FILLS[2]);
    control.unmap_from_guest();
    control.map_to_guest(9 * PAGE, true).unwrap();
    gm.write_at(9 * PAGE, &[WRITE_OVERRIDE_B]).unwrap();
    assert_eq!(read_file_byte(file, PAGE), WRITE_OVERRIDE_B);
    region.unmap(0, 3 * PAGE as usize).unwrap();
    assert!(gm.read_at(9 * PAGE, &mut [0]).is_err());
    control.unmap_from_guest();
}

// Test: Switch legacy VGA RAM visibility across Unmapped, ReadOnly, and
//       ReadWrite, then reject a sub-range change.
// Expected: RAM overrides device memory, Unmapped reveals the overlay,
//       ReadOnly blocks writes, ReadWrite restores RAM, and sub-range fails.
#[async_test]
async fn legacy_ram_visibility_controls_device_overlay() {
    let (manager, mut control) = legacy_vga_manager(VGA_RAM_BYTE, VGA_DEVICE_BYTE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    let vis = manager.ram_visibility_control();
    let vga = MemoryRange::new(VGA_BASE..VGA_BASE + VGA_SIZE as u64);
    assert_eq!(read_byte(&gm, VGA_BASE), VGA_RAM_BYTE);
    vis.set_ram_visibility(vga, RamVisibility::Unmapped)
        .await
        .unwrap();
    assert_eq!(read_byte(&gm, VGA_BASE), VGA_DEVICE_BYTE);
    vis.set_ram_visibility(vga, RamVisibility::ReadOnly)
        .await
        .unwrap();
    assert!(
        read_byte(&gm, VGA_BASE) == VGA_RAM_BYTE
            && gm.write_at(VGA_BASE, &[REJECTED_WRITE_BYTE]).is_err()
    );
    vis.set_ram_visibility(vga, RamVisibility::ReadWrite)
        .await
        .unwrap();
    gm.write_at(VGA_BASE, &[VGA_UPDATED_BYTE]).unwrap();
    assert_eq!(read_byte(&gm, VGA_BASE), VGA_UPDATED_BYTE);
    let sub = MemoryRange::new(VGA_BASE..VGA_BASE + PAGE);
    assert!(
        vis.set_ram_visibility(sub, RamVisibility::Unmapped)
            .await
            .is_err()
    );
    control.unmap_from_guest();
}

// Test: Submit unaligned and overflowing device offsets and GPAs, then map a
//       valid page.
// Expected: Invalid inputs return InvalidInput without blocking a valid map.
#[async_test]
async fn invalid_device_ranges_do_not_prevent_later_mapping() {
    let manager = manager(vec![MemoryRange::new(0..PAGE)], 4 * PAGE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    let mapper = manager.device_memory_mapper();
    let (mut control, region) = mapper
        .new_region(PAGE as usize, "invalid-ranges".into())
        .unwrap();
    let file = backing(&vec![RETRY_VALID_BYTE; PAGE as usize]);
    let kind = std::io::ErrorKind::InvalidInput;
    for (offset, len) in [(1, PAGE as usize), (0, 1), (usize::MAX, PAGE as usize)] {
        assert_eq!(
            region.map(offset, &file, 0, len, true).unwrap_err().kind(),
            kind
        );
        assert_eq!(region.unmap(offset, len).unwrap_err().kind(), kind);
    }
    for gpa in [1, u64::MAX - PAGE + 1] {
        assert_eq!(control.map_to_guest(gpa, true).unwrap_err().kind(), kind);
    }
    region.map(0, &file, 0, PAGE as usize, true).unwrap();
    control.map_to_guest(2 * PAGE, true).unwrap();
    assert_eq!(read_byte(&gm, 2 * PAGE), RETRY_VALID_BYTE);
    control.unmap_from_guest();
}

// Test: Place two same-priority device regions at partially overlapping GPAs,
//       then relocate the second.
// Expected: Overlap fails without disturbing the first region, and the second
//       maps cleanly elsewhere.
#[async_test]
async fn partial_device_overlap_preserves_existing_mapping() {
    let manager = manager(vec![MemoryRange::new(0..PAGE)], 6 * PAGE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    let mut first = filled_region(&manager, "first", 2, FIRST_REGION_BYTE);
    let mut second = filled_region(&manager, "second", 2, SECOND_REGION_BYTE);
    first.map_to_guest(2 * PAGE, true).unwrap();
    assert!(second.map_to_guest(3 * PAGE, true).is_err());
    let mut actual = vec![0; 2 * PAGE as usize];
    gm.read_at(2 * PAGE, &mut actual).unwrap();
    assert_eq!(actual, vec![FIRST_REGION_BYTE; 2 * PAGE as usize]);
    assert!(gm.read_at(4 * PAGE, &mut [0]).is_err());
    second.map_to_guest(4 * PAGE, true).unwrap();
    gm.read_at(4 * PAGE, &mut actual).unwrap();
    assert_eq!(actual, vec![SECOND_REGION_BYTE; 2 * PAGE as usize]);
    first.unmap_from_guest();
    second.unmap_from_guest();
}

// Test: Add a writable mapping from a read-only fd to a live region, then
//       retry with a writable fd.
// Expected: The OS mapping error leaves no partial mapping, and the retry
//       exposes the file data.
#[async_test]
async fn failed_live_file_mapping_can_be_retried() {
    let manager = manager(vec![MemoryRange::new(0..PAGE)], 4 * PAGE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    let (mut control, region) = manager
        .device_memory_mapper()
        .new_region(PAGE as usize, "retry-file".into())
        .unwrap();
    control.map_to_guest(2 * PAGE, true).unwrap();
    let backing = backing(&vec![LIVE_RETRY_BYTE; PAGE as usize]);
    let read_only = read_only_clone(&backing);
    assert!(region.map(0, &read_only, 0, PAGE as usize, true).is_err());
    assert!(gm.read_at(2 * PAGE, &mut [0]).is_err());
    region.map(0, &backing, 0, PAGE as usize, true).unwrap();
    assert_eq!(read_byte(&gm, 2 * PAGE), LIVE_RETRY_BYTE);
    control.unmap_from_guest();
}

// Test: Enable a two-page region whose second backing is read-only as
//       writable, then retry read-only.
// Expected: Failure rolls back the first page too; read-only retry exposes
//       both pages without writes.
#[async_test]
async fn failed_region_enable_rolls_back_all_pages_and_allows_retry() {
    let manager = manager(vec![MemoryRange::new(0..PAGE)], 6 * PAGE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    let (mut control, region) = manager
        .device_memory_mapper()
        .new_region(2 * PAGE as usize, "enable-retry".into())
        .unwrap();
    let first = backing(&vec![ROLLBACK_PAGE_A; PAGE as usize]);
    let second = backing(&vec![ROLLBACK_PAGE_B; PAGE as usize]);
    let read_only = read_only_clone(&second);
    region.map(0, &first, 0, PAGE as usize, true).unwrap();
    region
        .map(PAGE as usize, &read_only, 0, PAGE as usize, true)
        .unwrap();
    assert!(control.map_to_guest(2 * PAGE, true).is_err());
    assert!(gm.read_at(2 * PAGE, &mut [0]).is_err() && gm.read_at(3 * PAGE, &mut [0]).is_err());
    control.map_to_guest(2 * PAGE, false).unwrap();
    assert_eq!(
        (read_byte(&gm, 2 * PAGE), read_byte(&gm, 3 * PAGE)),
        (ROLLBACK_PAGE_A, ROLLBACK_PAGE_B)
    );
    assert!(gm.write_at(2 * PAGE, &[0]).is_err() && gm.write_at(3 * PAGE, &[0]).is_err());
    control.unmap_from_guest();
}

// IGNORED: DeviceMemoryRegion::unmap retains mappings inside the removed range
// and discards unaffected mappings. Relocation resurrects the removed page.
//
// Test: Remove one complete device mapping and then relocate the device.
// Expected: The removed page stays inaccessible while the unaffected page
//       retains its backing and contents after relocation.
#[async_test]
#[ignore = "product regression: unmap retains removed backing across relocation"]
async fn removed_mapping_stays_removed_after_relocation() {
    let manager = manager(vec![MemoryRange::new(0..PAGE)], 8 * PAGE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    let (mut control, region) = manager
        .device_memory_mapper()
        .new_region(2 * PAGE as usize, "unmap-cache".into())
        .unwrap();
    let backing = backing(&vec![UNMAP_CACHE_BYTE; 2 * PAGE as usize]);
    region.map(0, &backing, 0, PAGE as usize, true).unwrap();
    region
        .map(PAGE as usize, &backing, PAGE, PAGE as usize, true)
        .unwrap();
    control.map_to_guest(2 * PAGE, true).unwrap();
    region.unmap(0, PAGE as usize).unwrap();
    assert!(gm.read_at(2 * PAGE, &mut [0]).is_err());
    assert_eq!(read_byte(&gm, 3 * PAGE), UNMAP_CACHE_BYTE);
    control.map_to_guest(5 * PAGE, true).unwrap();
    assert!(gm.read_at(5 * PAGE, &mut [0]).is_err());
    assert_eq!(read_byte(&gm, 6 * PAGE), UNMAP_CACHE_BYTE);
    control.unmap_from_guest();
}

// Test: Map the same backing page through writable and read-only device views.
// Expected: Both views share underlying bytes with independent write perms.
#[async_test]
async fn shared_device_views_enforce_independent_permissions() {
    let manager = manager(vec![MemoryRange::new(0..PAGE)], 8 * PAGE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    let (mut writer, mut reader, _file, _data) = shared_view_pair(&manager, SHARED_VIEW_FILLS);
    writer.map_to_guest(2 * PAGE, true).unwrap();
    reader.map_to_guest(3 * PAGE, false).unwrap();
    gm.write_at(2 * PAGE, &[SHARED_WRITE_BYTE]).unwrap();
    assert_eq!(
        [read_byte(&gm, 2 * PAGE), read_byte(&gm, 3 * PAGE)],
        [SHARED_WRITE_BYTE, SHARED_WRITE_BYTE]
    );
    assert!(gm.write_at(3 * PAGE, &[REJECTED_WRITE_BYTE]).is_err());
    writer.unmap_from_guest();
    reader.unmap_from_guest();
}

// Test: Unmap one shared device view and relocate the surviving view writable.
// Expected: The removed view is inaccessible, the surviving view relocates
//       with its offset, and writes hit the file without touching RAM.
#[async_test]
async fn surviving_shared_device_view_relocates_independently() {
    let manager = manager(vec![MemoryRange::new(0..PAGE)], 8 * PAGE).await;
    let gm = manager.client().guest_memory().await.unwrap();
    gm.write_at(0, &[SHARED_RAM_BYTE]).unwrap();
    let (mut writer, mut reader, file, mut expected) =
        shared_view_pair(&manager, SHARED_VIEW_FILLS);
    writer.map_to_guest(2 * PAGE, true).unwrap();
    reader.map_to_guest(3 * PAGE, false).unwrap();
    writer.unmap_from_guest();
    assert!(gm.read_at(2 * PAGE, &mut [0]).is_err());
    reader.map_to_guest(5 * PAGE, true).unwrap();
    assert!(gm.read_at(3 * PAGE, &mut [0]).is_err());
    gm.write_at(5 * PAGE, &[SHARED_RELOC_BYTE]).unwrap();
    expected[PAGE as usize] = SHARED_RELOC_BYTE;
    let mut actual = vec![0; expected.len()];
    let os_file = std::fs::File::from(OwnedFd::from(file));
    std::os::unix::fs::FileExt::read_exact_at(&os_file, &mut actual, 0).unwrap();
    assert_eq!((actual, read_byte(&gm, 0)), (expected, SHARED_RAM_BYTE));
    reader.unmap_from_guest();
}
