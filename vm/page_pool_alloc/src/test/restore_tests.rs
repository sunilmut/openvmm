// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Save/restore unit tests for `page_pool_alloc` covering leaked allocations,
//! restore mismatch preservation, and rejected pool restores.

use super::BiasedMapper;
use crate::Error;
use crate::PAGE_SIZE;
use crate::PagePool;
use crate::TestMapper;
use crate::UnrestoredAllocations;
use crate::save_restore::PagePoolState;
use memory_range::MemoryRange;
use safeatomic::AtomicSliceOps;
use std::sync::Arc;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveRestore;

const PAGE_LEN: usize = PAGE_SIZE as usize;

fn save_survivor_and_missing(ranges: &[MemoryRange]) -> PagePoolState {
    let mut pool = PagePool::new(ranges, TestMapper::new(8).unwrap()).unwrap();
    let survivor = pool.allocator("survivor".into()).unwrap();
    let missing = pool.allocator("missing-device".into()).unwrap();
    let surviving = survivor
        .alloc(1.try_into().unwrap(), "live".into())
        .unwrap();
    let abandoned = missing
        .alloc(1.try_into().unwrap(), "abandoned".into())
        .unwrap();
    assert_eq!((surviving.base_pfn(), abandoned.base_pfn()), (2, 3));
    pool.save().unwrap()
}

fn restore_and_leak_missing(ranges: &[MemoryRange], snapshot: PagePoolState) -> PagePoolState {
    let mut pool = PagePool::new(ranges, TestMapper::new(8).unwrap()).unwrap();
    pool.restore(snapshot).unwrap();
    let survivor = pool.allocator("survivor".into()).unwrap();
    let _surviving = survivor.restore_alloc(2, 1.try_into().unwrap()).unwrap();
    assert!(matches!(
        pool.validate_restore(false),
        Err(UnrestoredAllocations)
    ));
    pool.validate_restore(true).unwrap();
    pool.validate_restore(false).unwrap();
    let missing = pool.allocator("missing-device".into()).unwrap();
    assert!(matches!(
        missing.restore_alloc(3, 1.try_into().unwrap()),
        Err(Error::NoMatchingAllocation)
    ));
    pool.save().unwrap()
}

fn save_biased_owner_snapshot(ranges: &[MemoryRange], mapper: Arc<TestMapper>) -> PagePoolState {
    let mut pool = PagePool::new(ranges, BiasedMapper::new(mapper, 16 * PAGE_SIZE)).unwrap();
    let owner = pool.allocator("owner".into()).unwrap();
    let allocation = owner.alloc(2.try_into().unwrap(), "saved".into()).unwrap();
    allocation.mapping().atomic_fill(0xa5);
    pool.save().unwrap()
}

fn save_empty_pool(ranges: &[MemoryRange]) -> PagePoolState {
    let mut source = PagePool::new(ranges, TestMapper::new(6).unwrap()).unwrap();
    source.save().unwrap()
}

fn assert_restore_mismatch(
    pool: &PagePool,
    allocator: &crate::PagePoolAllocator,
    pfn: u64,
    pages: u64,
) {
    assert!(matches!(
        allocator.restore_alloc(pfn, pages.try_into().unwrap()),
        Err(Error::NoMatchingAllocation)
    ));
    assert!(matches!(
        pool.validate_restore(false),
        Err(UnrestoredAllocations)
    ));
}

fn assert_oom(allocator: &crate::PagePoolAllocator, pages: u64, tag: &str) {
    assert!(matches!(
        allocator.alloc(pages.try_into().unwrap(), tag.into()),
        Err(Error::PagePoolOutOfMemory { size, .. }) if size == pages
    ));
}

// Test: Restore one allocation, leak an unmatched allocation, and save/restore
// the resulting pool again.
// Expected: Validation resolves without freeing the missing device's page;
// surviving allocations and free capacity remain usable on second restore.
#[test]
fn deliberately_leaked_pages_remain_unavailable_across_another_restore() {
    let ranges = [MemoryRange::from_4k_gpn_range(2..6)];
    let snapshot = save_survivor_and_missing(&ranges);
    let snapshot_with_leak = restore_and_leak_missing(&ranges, snapshot);

    let mut pool = PagePool::new(&ranges, TestMapper::new(8).unwrap()).unwrap();
    pool.restore(snapshot_with_leak).unwrap();
    let survivor = pool.allocator("survivor".into()).unwrap();
    let surviving = survivor.restore_alloc(2, 1.try_into().unwrap()).unwrap();
    assert_eq!((surviving.base_pfn(), surviving.size_pages()), (2, 1));
    pool.validate_restore(false).unwrap();
    let missing = pool.allocator("missing-device".into()).unwrap();
    assert!(matches!(
        missing.restore_alloc(3, 1.try_into().unwrap()),
        Err(Error::NoMatchingAllocation)
    ));
    let free = missing
        .alloc(2.try_into().unwrap(), "free-pages".into())
        .unwrap();
    assert_eq!((free.base_pfn(), free.size_pages()), (4, 2));
    assert!(matches!(
        missing.alloc(1.try_into().unwrap(), "must-not-reuse-leaked".into()),
        Err(Error::PagePoolOutOfMemory { size: 1, .. })
    ));
}

fn read_alloc_bytes(handle: &crate::PagePoolHandle, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    handle.mapping().atomic_read(&mut bytes);
    bytes
}

fn assert_all_restore_mismatches(
    pool: &PagePool,
    owner: &crate::PagePoolAllocator,
    peer: &crate::PagePoolAllocator,
) {
    for (alloc, pfn, pages) in [
        (peer, 2, 2),
        (owner, 3, 2),
        (owner, 18, 2),
        (owner, 2, 1),
        (owner, 2, 3),
    ] {
        assert_restore_mismatch(pool, alloc, pfn, pages);
    }
}

// Test: Attempt restore with the wrong device, PFN, or size before restoring
// the exact saved allocation over its biased backing.
// Expected: Mismatches preserve pending ownership and bytes; the exact restore
// retains unbiased identity and cannot be repeated.
#[test]
fn failed_restore_matches_preserve_pending_allocation_and_bytes() {
    let mapper = Arc::new(TestMapper::new(6).unwrap());
    let ranges = [MemoryRange::from_4k_gpn_range(2..5)];
    let snapshot = save_biased_owner_snapshot(&ranges, mapper.clone());
    let mut pool = PagePool::new(&ranges, BiasedMapper::new(mapper, 16 * PAGE_SIZE)).unwrap();
    pool.restore(snapshot).unwrap();
    let owner = pool.allocator("owner".into()).unwrap();
    let peer = pool.allocator("peer".into()).unwrap();
    assert_all_restore_mismatches(&pool, &owner, &peer);

    let restored = owner.restore_alloc(2, 2.try_into().unwrap()).unwrap();
    assert_eq!(restored.base_pfn_without_bias(), 2);
    assert_eq!((restored.base_pfn(), restored.size_pages()), (18, 2));
    assert_eq!(
        read_alloc_bytes(&restored, 2 * PAGE_LEN),
        vec![0xa5; 2 * PAGE_LEN]
    );
    assert!(matches!(
        owner.restore_alloc(2, 2.try_into().unwrap()),
        Err(Error::NoMatchingAllocation)
    ));
    pool.validate_restore(false).unwrap();
    let free = peer.alloc(1.try_into().unwrap(), "free".into()).unwrap();
    assert_eq!(free.base_pfn_without_bias(), 4);
    assert_oom(&owner, 1, "full");
}

// Test: Restore a snapshot saved from one range into a pool with another range.
// Expected: Restore returns InvalidSavedState without consuming destination
// capacity.
#[test]
fn rejected_range_mismatch_restore_preserves_destination_capacity() {
    let snapshot = save_empty_pool(&[MemoryRange::from_4k_gpn_range(2..5)]);
    let mut different = PagePool::new(
        &[MemoryRange::from_4k_gpn_range(1..4)],
        TestMapper::new(6).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        different.restore(snapshot),
        Err(RestoreError::InvalidSavedState(_))
    ));
    let allocator = different.allocator("different".into()).unwrap();
    let whole = allocator
        .alloc(3.try_into().unwrap(), "whole".into())
        .unwrap();
    assert_eq!((whole.base_pfn_without_bias(), whole.size_pages()), (1, 3));
}

// Test: Restore a snapshot into a pool that already owns a live allocation.
// Expected: Restore returns InvalidSavedState without changing live bytes or
// consuming remaining free pages.
#[test]
fn rejected_live_pool_restore_preserves_allocation_and_capacity() {
    let ranges = [MemoryRange::from_4k_gpn_range(2..5)];
    let snapshot = save_empty_pool(&ranges);
    let mut live = PagePool::new(&ranges, TestMapper::new(6).unwrap()).unwrap();
    let allocator = live.allocator("live".into()).unwrap();
    let allocation = allocator
        .alloc(1.try_into().unwrap(), "live".into())
        .unwrap();
    allocation.mapping().atomic_fill(0x81);
    assert!(matches!(
        live.restore(snapshot),
        Err(RestoreError::InvalidSavedState(_))
    ));
    let mut bytes = vec![0; PAGE_LEN];
    allocation.mapping().atomic_read(&mut bytes);
    assert_eq!(bytes, vec![0x81; bytes.len()]);
    let remaining = allocator
        .alloc(2.try_into().unwrap(), "remaining".into())
        .unwrap();
    assert_eq!(
        (remaining.base_pfn_without_bias(), remaining.size_pages()),
        (3, 2)
    );
    assert!(matches!(
        allocator.alloc(1.try_into().unwrap(), "full".into()),
        Err(Error::PagePoolOutOfMemory { size: 1, .. })
    ));
}
