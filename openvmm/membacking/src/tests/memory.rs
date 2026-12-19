// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests guest memory builder validation, shared backing transfer, private RAM,
//! and fault boundaries.

use super::PAGE;
use super::backing;
use super::manager;
use super::read_byte;
use crate::GuestMemoryBuilder;
use crate::MemoryBuildError;
use crate::RamBackingRequest;
use crate::SharedMemoryBacking;
use memory_range::MemoryRange;
use pal_async::async_test;
use test_with_tracing::test;

const LEGACY_RAM_SIZE: u64 = 0x10_0000;
const HUGEPAGE_2M: u64 = 0x20_0000;
const SPARSE_SECOND_PAGE: u64 = 3 * PAGE;
const SPARSE_MAX_ADDR: u64 = 5 * PAGE;
const HOLE_PROBE_BYTE: u8 = 0x5c;
const MARKER_BYTE: u8 = 0xad;
const MARKER_OFFSET: u64 = 2 * PAGE + 7;
const TAIL_PATCH: [u8; 4] = [0x5c, 0x28, 0xa1, 0x73];
const INVALID_HUGEPAGE_SIZE: u64 = 3;
const IMPOSSIBLE_MAX_ADDR: u64 = 1 << 63;

fn sparse_page_patterns() -> (Vec<u8>, Vec<u8>) {
    let first: Vec<u8> = (0..PAGE).map(|i| (i % 251) as u8).collect();
    let second: Vec<u8> = (0..PAGE).map(|i| 255 - (i % 239) as u8).collect();
    (first, second)
}

async fn restart_sparse_manager(
    second_page: u64,
    max_addr: u64,
) -> (crate::GuestMemoryManager, Vec<u8>, Vec<u8>) {
    let ranges = vec![
        MemoryRange::new(0..PAGE),
        MemoryRange::new(second_page..second_page + PAGE),
    ];
    let original = manager(ranges.clone(), max_addr).await;
    let gm = original.client().guest_memory().await.unwrap();
    let (first, second) = sparse_page_patterns();
    gm.write_at(0, &first).unwrap();
    gm.write_at(second_page, &second).unwrap();
    let fd: std::os::fd::OwnedFd = original
        .shared_memory_backing()
        .unwrap()
        .into_mappable()
        .into();
    let transferred = SharedMemoryBacking::from_mappable(fd.into());
    drop((gm, original));
    let restored = GuestMemoryBuilder::new()
        .add_backing(RamBackingRequest::new(ranges).existing_mappable(transferred.into_mappable()))
        .build(max_addr)
        .await
        .unwrap();
    (restored, first, second)
}

// Test: Export shared RAM backing, transfer its owned fd, and rebuild.
// Expected: Complete sparse RAM payloads and address holes survive transfer.
#[async_test]
async fn shared_backing_restart_preserves_sparse_ram_and_holes() {
    let (restored, first, second) =
        restart_sparse_manager(SPARSE_SECOND_PAGE, SPARSE_MAX_ADDR).await;
    let gm = restored.client().guest_memory().await.unwrap();
    let mut actual = vec![0; PAGE as usize];
    gm.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, first);
    gm.read_at(SPARSE_SECOND_PAGE, &mut actual).unwrap();
    assert_eq!(actual, second);
    for address in [
        PAGE,
        SPARSE_SECOND_PAGE - 1,
        SPARSE_SECOND_PAGE + PAGE,
        SPARSE_MAX_ADDR,
    ] {
        assert!(gm.read_at(address, &mut [0]).is_err());
        assert!(gm.write_at(address, &[HOLE_PROBE_BYTE]).is_err());
    }
}

// Test: Write the tail of a restarted sparse RAM region and read via a new
//       client.
// Expected: Fresh clients see updated bytes without changing neighboring RAM.
#[async_test]
async fn shared_backing_restart_propagates_subsequent_writes_to_fresh_clients() {
    let (restored, first, mut expected) =
        restart_sparse_manager(SPARSE_SECOND_PAGE, SPARSE_MAX_ADDR).await;
    let gm = restored.client().guest_memory().await.unwrap();
    let tail_offset = SPARSE_SECOND_PAGE + PAGE - TAIL_PATCH.len() as u64;
    gm.write_at(tail_offset, &TAIL_PATCH).unwrap();
    let fresh = restored.client().guest_memory().await.unwrap();
    expected[PAGE as usize - TAIL_PATCH.len()..].copy_from_slice(&TAIL_PATCH);
    let mut actual = vec![0; PAGE as usize];
    fresh.read_at(SPARSE_SECOND_PAGE, &mut actual).unwrap();
    assert_eq!(actual, expected);
    fresh.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, first);
}

// Test: Build prefetched shared and private managers with THP enabled.
// Expected: RAM is zeroed and writable, holes reject access, and only shared
//       RAM is exportable.
#[async_test]
async fn private_and_prefetched_ram_have_consistent_access_and_sharing() {
    for private in [false, true] {
        let manager = GuestMemoryBuilder::new()
            .supports_memory_fault_resolution(true)
            .add_backing(
                RamBackingRequest::new(vec![MemoryRange::new(PAGE..3 * PAGE)])
                    .private_memory(private)
                    .prefetch(true)
                    .transparent_hugepages(true),
            )
            .build(4 * PAGE)
            .await
            .unwrap();
        let gm = manager.client().guest_memory().await.unwrap();
        assert_eq!(read_byte(&gm, PAGE), 0);
        gm.write_at(MARKER_OFFSET, &[MARKER_BYTE]).unwrap();
        assert_eq!(read_byte(&gm, MARKER_OFFSET), MARKER_BYTE);
        assert!(gm.read_at(0, &mut [0]).is_err());
        assert_eq!(manager.shared_memory_backing().is_none(), private);
        assert_eq!(gm.sharing().is_none(), private);
    }
}

// Test: Build a guest memory manager with no RAM backings.
// Expected: No shared backing is exported and guest reads fail.
#[async_test]
async fn empty_memory_manager_has_no_shared_backing_or_readable_ram() {
    let manager = GuestMemoryBuilder::new().build(PAGE).await.unwrap();
    assert!(manager.shared_memory_backing().is_none());
    let gm = manager.client().guest_memory().await.unwrap();
    assert!(gm.read_at(0, &mut [0]).is_err());
}

// Test: Resolve valid, unmapped, out-of-range, and cross-backing faults.
// Expected: Valid faults return their uniform range; invalid ranges fail.
#[async_test]
async fn fault_resolution_obeys_ram_boundaries() {
    let manager = GuestMemoryBuilder::new()
        .supports_memory_fault_resolution(true)
        .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..PAGE)]))
        .add_backing(RamBackingRequest::new(vec![MemoryRange::new(
            PAGE..2 * PAGE,
        )]))
        .build(4 * PAGE)
        .await
        .unwrap();
    assert!(manager.shared_memory_backing().is_none());
    let resolver = manager.memory_fault_resolver();
    for write in [false, true] {
        let page = MemoryRange::new(0..PAGE);
        assert_eq!(resolver.resolve(page, write).unwrap(), page);
        for invalid in [
            MemoryRange::new(2 * PAGE..3 * PAGE),
            MemoryRange::new(4 * PAGE..5 * PAGE),
            MemoryRange::new(0..2 * PAGE),
        ] {
            assert!(resolver.resolve(invalid, write).is_err());
        }
    }
}

async fn build_single_err(
    req: RamBackingRequest,
    x86_legacy: bool,
    max_addr: u64,
) -> MemoryBuildError {
    match GuestMemoryBuilder::new()
        .x86_legacy_support(x86_legacy)
        .add_backing(req)
        .build(max_addr)
        .await
    {
        Err(err) => err,
        Ok(_) => panic!("expected build error"),
    }
}

// Test: Combine private RAM with x86 legacy, existing file backing, or
//       hugepages.
// Expected: Each incompatible combination returns its specific error variant.
#[async_test]
async fn private_memory_rejects_incompatible_backing_options() {
    let range = || vec![MemoryRange::new(0..LEGACY_RAM_SIZE)];
    let fd = backing(&vec![0; PAGE as usize]);
    let req1 = RamBackingRequest::new(range()).private_memory(true);
    assert!(matches!(
        build_single_err(req1, true, LEGACY_RAM_SIZE).await,
        MemoryBuildError::PrivateMemoryWithLegacy
    ));
    let req2 = RamBackingRequest::new(range())
        .private_memory(true)
        .existing_mappable(fd);
    assert!(matches!(
        build_single_err(req2, false, LEGACY_RAM_SIZE).await,
        MemoryBuildError::PrivateMemoryWithExistingBacking
    ));
    let req3 = RamBackingRequest::new(range())
        .private_memory(true)
        .hugepages(None);
    assert!(matches!(
        build_single_err(req3, false, LEGACY_RAM_SIZE).await,
        MemoryBuildError::HugepagesWithPrivateMemory
    ));
}

// Test: Request hugepages with legacy support, missing low RAM, or an alias
//       map that does not fit.
// Expected: Construction reports each specific layout validation error.
#[async_test]
async fn legacy_and_alias_layout_validation_reports_specific_errors() {
    let req1 = RamBackingRequest::new(vec![MemoryRange::new(0..LEGACY_RAM_SIZE)]).hugepages(None);
    assert!(matches!(
        build_single_err(req1, true, LEGACY_RAM_SIZE).await,
        MemoryBuildError::HugepagesWithLegacy
    ));
    let req2 = RamBackingRequest::new(vec![MemoryRange::new(PAGE..2 * PAGE)]);
    assert!(matches!(
        build_single_err(req2, true, 2 * PAGE).await,
        MemoryBuildError::InvalidRamForX86
    ));
    let bad_alias = GuestMemoryBuilder::new()
        .vtl0_alias_map(Some(PAGE))
        .build(2 * PAGE)
        .await;
    assert!(matches!(bad_alias, Err(MemoryBuildError::AliasMapWontFit)));
}

// Test: Request invalid hugepage sizes and unaligned RAM layouts via builder.
// Expected: Invalid size, total size, and range alignment return distinct
//       validation errors.
#[async_test]
async fn hugepage_validation_rejects_bad_layouts_before_allocation() {
    let req1 = RamBackingRequest::new(vec![MemoryRange::new(0..PAGE)])
        .hugepages(Some(INVALID_HUGEPAGE_SIZE));
    assert!(matches!(
        build_single_err(req1, false, PAGE).await,
        MemoryBuildError::InvalidHugepageSize(_)
    ));
    let req2 = RamBackingRequest::new(vec![MemoryRange::new(0..PAGE)]).hugepages(None);
    assert!(matches!(
        build_single_err(req2, false, PAGE).await,
        MemoryBuildError::HugepageRamSizeUnaligned { .. }
    ));
    let ranges = vec![
        MemoryRange::new(0..PAGE),
        MemoryRange::new(HUGEPAGE_2M + PAGE..2 * HUGEPAGE_2M),
    ];
    let req3 = RamBackingRequest::new(ranges).hugepages(Some(HUGEPAGE_2M));
    assert!(matches!(
        build_single_err(req3, false, 2 * HUGEPAGE_2M).await,
        MemoryBuildError::HugepageRamRangeUnaligned { .. }
    ));
}

// Test: Request a VA reservation larger than user space with no RAM backing.
// Expected: Construction reports MemoryBuildError::VaMapper cleanly.
#[async_test]
async fn impossible_address_space_reports_reservation_error() {
    let result = GuestMemoryBuilder::new().build(IMPOSSIBLE_MAX_ADDR).await;
    assert!(matches!(result, Err(MemoryBuildError::VaMapper(_))));
}
