// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

// Test: Restore one allocation, leak an unmatched allocation, and save/restore
//       the resulting pool again.
// Expected: Validation resolves without freeing the missing device's page;
//       surviving allocations and free capacity remain usable on second restore.
#[test]
fn deliberately_leaked_pages_remain_unavailable_across_another_restore() {
    let ranges = [MemoryRange::from_4k_gpn_range(2..6)];
    let snapshot = {
        let mut pool = PagePool::new(&ranges, TestMapper::new(8).unwrap()).unwrap();
        let survivor = pool.allocator("survivor".into()).unwrap();
        let missing = pool.allocator("missing-device".into()).unwrap();
        let surviving = survivor
            .alloc(1.try_into().unwrap(), "live".into())
            .unwrap();
        let abandoned = missing
            .alloc(1.try_into().unwrap(), "abandoned".into())
            .unwrap();
        assert_eq!(surviving.base_pfn(), 2);
        assert_eq!(abandoned.base_pfn(), 3);
        pool.save().unwrap()
    };
    let snapshot_with_leak = {
        let mut pool = PagePool::new(&ranges, TestMapper::new(8).unwrap()).unwrap();
        pool.restore(snapshot).unwrap();
        let survivor = pool.allocator("survivor".into()).unwrap();
        let _surviving = survivor.restore_alloc(2, 1.try_into().unwrap()).unwrap();
        assert!(pool.validate_restore(false).is_err());
        pool.validate_restore(true).unwrap();
        pool.validate_restore(false).unwrap();
        let missing = pool.allocator("missing-device".into()).unwrap();
        assert!(matches!(
            missing.restore_alloc(3, 1.try_into().unwrap()),
            Err(crate::Error::NoMatchingAllocation)
        ));
        pool.save().unwrap()
    };
    let mut pool = PagePool::new(&ranges, TestMapper::new(8).unwrap()).unwrap();
    pool.restore(snapshot_with_leak).unwrap();
    let survivor = pool.allocator("survivor".into()).unwrap();
    let surviving = survivor.restore_alloc(2, 1.try_into().unwrap()).unwrap();
    assert_eq!(surviving.base_pfn(), 2);
    assert_eq!(surviving.size_pages(), 1);
    pool.validate_restore(false).unwrap();
    let missing = pool.allocator("missing-device".into()).unwrap();
    assert!(matches!(
        missing.restore_alloc(3, 1.try_into().unwrap()),
        Err(crate::Error::NoMatchingAllocation)
    ));
    let free = missing
        .alloc(2.try_into().unwrap(), "free-pages".into())
        .unwrap();
    assert_eq!(free.base_pfn(), 4);
    assert_eq!(free.size_pages(), 2);
    assert!(matches!(
        missing.alloc(1.try_into().unwrap(), "must-not-reuse-leaked".into()),
        Err(crate::Error::PagePoolOutOfMemory { size: 1, .. })
    ));
}

// Test: Attempt restore with the wrong device, PFN, or size before restoring
//       the exact saved allocation over its biased backing.
// Expected: Mismatches do not consume pending ownership or change any bytes;
//       the exact restore retains unbiased identity and cannot be repeated.
#[test]
fn failed_restore_matches_preserve_pending_allocation_and_bytes() {
    let mapper = std::sync::Arc::new(TestMapper::new(6).unwrap());
    let ranges = [MemoryRange::from_4k_gpn_range(2..5)];
    let snapshot = {
        let mut pool =
            PagePool::new(&ranges, BiasedMapper::new(mapper.clone(), 16 * PAGE_SIZE)).unwrap();
        let owner = pool.allocator("owner".into()).unwrap();
        let allocation = owner.alloc(2.try_into().unwrap(), "saved".into()).unwrap();
        allocation.mapping().atomic_fill(0xa5);
        pool.save().unwrap()
    };
    let mut pool = PagePool::new(&ranges, BiasedMapper::new(mapper, 16 * PAGE_SIZE)).unwrap();
    pool.restore(snapshot).unwrap();
    let owner = pool.allocator("owner".into()).unwrap();
    let peer = pool.allocator("peer".into()).unwrap();
    for (allocator, pfn, pages) in [
        (&peer, 2, 2),
        (&owner, 3, 2),
        (&owner, 18, 2),
        (&owner, 2, 1),
        (&owner, 2, 3),
    ] {
        assert!(matches!(
            allocator.restore_alloc(pfn, pages.try_into().unwrap()),
            Err(crate::Error::NoMatchingAllocation)
        ));
        assert!(pool.validate_restore(false).is_err());
    }

    let restored = owner.restore_alloc(2, 2.try_into().unwrap()).unwrap();
    assert_eq!(restored.base_pfn_without_bias(), 2);
    assert_eq!(restored.base_pfn(), 18);
    assert_eq!(restored.size_pages(), 2);
    let mut bytes = vec![0; 2 * PAGE_SIZE as usize];
    restored.mapping().atomic_read(&mut bytes);
    assert_eq!(bytes, vec![0xa5; bytes.len()]);
    assert!(matches!(
        owner.restore_alloc(2, 2.try_into().unwrap()),
        Err(crate::Error::NoMatchingAllocation)
    ));
    pool.validate_restore(false).unwrap();
    let free = peer.alloc(1.try_into().unwrap(), "free".into()).unwrap();
    assert_eq!(free.base_pfn_without_bias(), 4);
    assert!(matches!(
        owner.alloc(1.try_into().unwrap(), "full".into()),
        Err(crate::Error::PagePoolOutOfMemory { size: 1, .. })
    ));
}

// Test: Restore a valid snapshot into a different range or a pool with a live
//       allocator and allocation.
// Expected: Incompatible ranges and existing owners return InvalidSavedState
//       without changing live bytes or consuming the destination's free pages.
#[test]
fn rejected_pool_restore_preserves_destination_capacity_and_live_allocation() {
    let ranges = [MemoryRange::from_4k_gpn_range(2..5)];
    let snapshot = || {
        let mut source = PagePool::new(&ranges, TestMapper::new(6).unwrap()).unwrap();
        source.save().unwrap()
    };
    let mut different = PagePool::new(
        &[MemoryRange::from_4k_gpn_range(1..4)],
        TestMapper::new(6).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        different.restore(snapshot()),
        Err(vmcore::save_restore::RestoreError::InvalidSavedState(_))
    ));
    let allocator = different.allocator("different".into()).unwrap();
    let whole = allocator
        .alloc(3.try_into().unwrap(), "whole".into())
        .unwrap();
    assert_eq!((whole.base_pfn_without_bias(), whole.size_pages()), (1, 3));

    let mut live = PagePool::new(&ranges, TestMapper::new(6).unwrap()).unwrap();
    let allocator = live.allocator("live".into()).unwrap();
    let allocation = allocator
        .alloc(1.try_into().unwrap(), "live".into())
        .unwrap();
    allocation.mapping().atomic_fill(0x81);
    assert!(matches!(
        live.restore(snapshot()),
        Err(vmcore::save_restore::RestoreError::InvalidSavedState(_))
    ));
    let mut bytes = vec![0; PAGE_SIZE as usize];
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
        Err(crate::Error::PagePoolOutOfMemory { size: 1, .. })
    ));
}
