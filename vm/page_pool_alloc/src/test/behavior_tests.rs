// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use std::sync::Arc;
use test_with_tracing::test;
use user_driver::DmaClient;

impl PoolSource for Arc<TestMapper> {
    fn address_bias(&self) -> u64 {
        self.as_ref().address_bias()
    }
    fn file_offset(&self, address: u64) -> u64 {
        self.as_ref().file_offset(address)
    }
    fn mappable(&self) -> MappableRef<'_> {
        self.as_ref().mappable()
    }
}

#[derive(Inspect)]
struct OffsetMapper {
    mapper: TestMapper,
    origin: u64,
}

impl PoolSource for OffsetMapper {
    fn address_bias(&self) -> u64 {
        0
    }

    fn file_offset(&self, address: u64) -> u64 {
        address - self.origin
    }

    fn mappable(&self) -> MappableRef<'_> {
        self.mapper.mappable()
    }
}

// Test: Save two devices' DMA allocations, restore over the same backing, and
//       attach pending buffers one device at a time.
// Expected: Each device receives only its original PFNs and complete bytes,
//       repeated attachment is empty, and validation waits for every device.
#[test]
fn attaching_pending_dma_buffers_preserves_contents_and_device_ownership() {
    let mapper = Arc::new(TestMapper::new(10).unwrap());
    let ranges = [MemoryRange::from_4k_gpn_range(2..8)];
    let snapshot = {
        let mut pool = PagePool::new(&ranges, mapper.clone()).unwrap();
        let first = pool.allocator("first-device".into()).unwrap();
        let second = pool.allocator("second-device".into()).unwrap();
        let first_block = first.allocate_dma_buffer(2 * PAGE_SIZE as usize).unwrap();
        let second_block = second.allocate_dma_buffer(PAGE_SIZE as usize).unwrap();
        let first_tail = first.allocate_dma_buffer(PAGE_SIZE as usize).unwrap();
        first_block.as_slice().atomic_fill(0xa1);
        second_block.as_slice().atomic_fill(0xb2);
        first_tail.as_slice().atomic_fill(0xc3);
        first_block.write_at(PAGE_SIZE as usize - 2, &[1, 0x81, 0xfe, 0xff]);
        pool.save().unwrap()
    };
    let mut pool = PagePool::new(&ranges, mapper).unwrap();
    pool.restore(snapshot).unwrap();
    let first = pool.allocator("first-device".into()).unwrap();
    let attached = first.attach_pending_buffers().unwrap();
    assert_eq!(attached.len(), 2);
    let first_block = attached
        .iter()
        .find(|block| block.pfns() == [2, 3])
        .unwrap();
    let mut bytes = vec![0; 2 * PAGE_SIZE as usize];
    first_block.read_at(0, &mut bytes);
    let mut expected = vec![0xa1; bytes.len()];
    expected[PAGE_SIZE as usize - 2..PAGE_SIZE as usize + 2]
        .copy_from_slice(&[1, 0x81, 0xfe, 0xff]);
    assert_eq!(bytes, expected);
    let first_tail = attached.iter().find(|block| block.pfns() == [5]).unwrap();
    let mut tail_bytes = vec![0; PAGE_SIZE as usize];
    first_tail.read_at(0, &mut tail_bytes);
    assert_eq!(tail_bytes, vec![0xc3; PAGE_SIZE as usize]);
    assert!(first.attach_pending_buffers().unwrap().is_empty());
    assert!(pool.validate_restore(false).is_err());
    let second = pool.allocator("second-device".into()).unwrap();
    let second_attached = second.attach_pending_buffers().unwrap();
    assert_eq!(second_attached.len(), 1);
    assert_eq!(second_attached[0].pfns(), &[4]);
    let mut second_bytes = vec![0; PAGE_SIZE as usize];
    second_attached[0].read_at(0, &mut second_bytes);
    assert_eq!(second_bytes, vec![0xb2; PAGE_SIZE as usize]);
    pool.validate_restore(false).unwrap();
}

// Test: Allocate from pre-dirtied biased backing, modify bytes across a page
//       boundary, then free and allocate again.
// Expected: Only allocated pages are zeroed, PFNs/size/bias are exact,
//       cross-page writes reach the backing, and reused memory is sanitized.
#[test]
fn dma_allocations_zero_reused_memory_and_preserve_biased_mapping() {
    let mapper = TestMapper::new(12).unwrap();
    let alias = mapper.sparse_mapping();
    alias
        .atomic_slice(0, 12 * PAGE_SIZE as usize)
        .atomic_fill(0xcc);
    let pool = PagePool::new(
        &[MemoryRange::from_4k_gpn_range(2..6)],
        BiasedMapper::new(mapper, 16 * PAGE_SIZE),
    )
    .unwrap();
    let allocator = pool.allocator("dma-device".into()).unwrap();
    let len = 2 * PAGE_SIZE as usize;
    let block = allocator.allocate_dma_buffer(len).unwrap();
    assert_eq!(block.len(), len);
    assert_eq!(block.pfns(), &[18, 19]);
    assert_eq!(block.pfn_bias(), 16);
    assert_eq!(block.base() as usize % PAGE_SIZE as usize, 0);
    let mut bytes = vec![0xa5; len];
    block.read_at(0, &mut bytes);
    assert_eq!(bytes, vec![0; len]);
    let mut untouched = vec![0; 2 * PAGE_SIZE as usize];
    alias
        .atomic_slice(0, untouched.len())
        .atomic_read(&mut untouched);
    assert_eq!(untouched, vec![0xcc; untouched.len()]);
    untouched.resize(8 * PAGE_SIZE as usize, 0);
    alias
        .atomic_slice(4 * PAGE_SIZE as usize, untouched.len())
        .atomic_read(&mut untouched);
    assert_eq!(untouched, vec![0xcc; untouched.len()]);
    block.write_at(PAGE_SIZE as usize - 2, &[0x80, 0, 0xfe, 0xff]);
    let mut changed = [0; 4];
    alias
        .atomic_slice(3 * PAGE_SIZE as usize - 2, 4)
        .atomic_read(&mut changed);
    assert_eq!(changed, [0x80, 0, 0xfe, 0xff]);
    drop(block);
    let reused = allocator.allocate_dma_buffer(len).unwrap();
    assert_eq!(reused.pfns(), &[18, 19]);
    reused.read_at(0, &mut bytes);
    assert_eq!(bytes, vec![0; len]);
}

// Test: Keep a spawner after dropping its pool, allocate DMA memory, and retain
//       only a small MemoryBlock view.
// Expected: The spawner remains usable; the view retains bytes and capacity
//       until its final owner drops, after which all pages are reusable.
#[test]
fn spawner_and_dma_subviews_retain_mapping_and_capacity_until_last_owner_drops() {
    let pool = PagePool::new(
        &[MemoryRange::from_4k_gpn_range(1..3)],
        TestMapper::new(4).unwrap(),
    )
    .unwrap();
    let spawner = pool.allocator_spawner();
    drop(pool);
    let allocator = spawner.allocator("retained-device".into()).unwrap();
    drop(spawner);
    let block = allocator
        .allocate_dma_buffer(2 * PAGE_SIZE as usize)
        .unwrap();
    let view = block.subblock(PAGE_SIZE as usize - 2, 4);
    view.write_at(0, &[1, 0x81, 0xfe, 0xff]);
    assert_eq!(view.pfns(), &[1, 2]);
    drop(block);
    let mut bytes = [0; 4];
    view.read_at(0, &mut bytes);
    assert_eq!(bytes, [1, 0x81, 0xfe, 0xff]);
    let error = allocator
        .allocate_dma_buffer(PAGE_SIZE as usize)
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<crate::Error>(),
        Some(crate::Error::PagePoolOutOfMemory { size: 1, .. })
    ));
    drop(view);
    let replacement = allocator
        .allocate_dma_buffer(2 * PAGE_SIZE as usize)
        .unwrap();
    assert_eq!(replacement.pfns(), &[1, 2]);
    replacement.read_at(PAGE_SIZE as usize - 2, &mut bytes);
    assert_eq!(bytes, [0; 4]);
}

// Test: Request zero and non-page-multiple DMA lengths before filling the pool.
// Expected: Specific errors do not consume pages; the valid allocation still
//       owns the entire pool.
#[test]
fn invalid_dma_lengths_do_not_consume_capacity() {
    let pool = PagePool::new(
        &[MemoryRange::from_4k_gpn_range(1..3)],
        TestMapper::new(4).unwrap(),
    )
    .unwrap();
    let allocator = pool.allocator("invalid-size-device".into()).unwrap();
    for len in [0, 1, PAGE_SIZE as usize - 1, PAGE_SIZE as usize + 1] {
        let error = allocator.allocate_dma_buffer(len).unwrap_err();
        assert_eq!(
            error.to_string(),
            if len == 0 {
                "allocation of size 0 not supported"
            } else {
                "not a page-size multiple"
            }
        );
    }
    let entire_pool = allocator
        .allocate_dma_buffer(2 * PAGE_SIZE as usize)
        .unwrap();
    assert_eq!(entire_pool.pfns(), &[1, 2]);
}

// Test: Request memory larger than either disjoint range, then allocate both
//       ranges and write independent cross-page data.
// Expected: Allocation cannot bridge a physical hole; failure preserves
//       capacity, buffers do not alias, and all hole bytes remain untouched.
#[test]
fn disjoint_dma_ranges_reject_cross_hole_allocations_without_consuming_capacity() {
    let mapper = TestMapper::new(8).unwrap();
    let alias = mapper.sparse_mapping();
    alias
        .atomic_slice(0, 8 * PAGE_SIZE as usize)
        .atomic_fill(0xcc);
    let pool = PagePool::new(
        &[
            MemoryRange::from_4k_gpn_range(1..3),
            MemoryRange::from_4k_gpn_range(5..7),
        ],
        mapper,
    )
    .unwrap();
    let allocator = pool.allocator("disjoint-device".into()).unwrap();
    let error = allocator
        .allocate_dma_buffer(3 * PAGE_SIZE as usize)
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<crate::Error>(),
        Some(crate::Error::PagePoolOutOfMemory { size: 3, .. })
    ));
    let first = allocator
        .allocate_dma_buffer(2 * PAGE_SIZE as usize)
        .unwrap();
    let second = allocator
        .allocate_dma_buffer(2 * PAGE_SIZE as usize)
        .unwrap();
    let mut ranges = [first.pfns().to_vec(), second.pfns().to_vec()];
    ranges.sort();
    assert_eq!(ranges, [vec![1, 2], vec![5, 6]]);
    let offset = PAGE_SIZE as usize - 2;
    first.write_at(offset, &[1, 0x81, 0xfe, 0xff]);
    second.write_at(offset, &[7, 0x82, 0xfd, 0xfc]);
    let mut bytes = [0; 4];
    first.read_at(offset, &mut bytes);
    assert_eq!(bytes, [1, 0x81, 0xfe, 0xff]);
    second.read_at(offset, &mut bytes);
    assert_eq!(bytes, [7, 0x82, 0xfd, 0xfc]);
    let mut hole = vec![0; 2 * PAGE_SIZE as usize];
    alias
        .atomic_slice(3 * PAGE_SIZE as usize, hole.len())
        .atomic_read(&mut hole);
    assert!(hole.iter().all(|byte| *byte == 0xcc));
}

// Test: Allocate biased guest PFNs through a source with a distinct file offset.
// Expected: PFNs retain guest identity while writes and zeroing affect only
//       the translated backing pages, not neighboring pages.
#[test]
fn translated_pool_source_preserves_guest_pfns_and_exact_backing_bytes() {
    let mapper = TestMapper::new(6).unwrap();
    let alias = mapper.sparse_mapping();
    alias
        .atomic_slice(0, 6 * PAGE_SIZE as usize)
        .atomic_fill(0xcc);
    let pool = PagePool::new(
        &[MemoryRange::from_4k_gpn_range(16..18)],
        BiasedMapper::new(
            OffsetMapper {
                mapper,
                origin: 14 * PAGE_SIZE,
            },
            32 * PAGE_SIZE,
        ),
    )
    .unwrap();
    let allocator = pool.allocator("translated".into()).unwrap();
    let block = allocator
        .allocate_dma_buffer(2 * PAGE_SIZE as usize)
        .unwrap();
    assert_eq!(block.pfns(), &[48, 49]);
    assert_eq!(block.pfn_bias(), 32);
    let mut zeroed = vec![0xa5; block.len()];
    block.read_at(0, &mut zeroed);
    assert_eq!(zeroed, vec![0; block.len()]);
    let pattern: Vec<_> = (0..block.len()).map(|index| (index % 251) as u8).collect();
    block.write_at(0, &pattern);
    let mut backing = vec![0; 6 * PAGE_SIZE as usize];
    alias
        .atomic_slice(0, backing.len())
        .atomic_read(&mut backing);
    let mut expected = vec![0xcc; backing.len()];
    expected[2 * PAGE_SIZE as usize..4 * PAGE_SIZE as usize].copy_from_slice(&pattern);
    assert_eq!(backing, expected);
}
