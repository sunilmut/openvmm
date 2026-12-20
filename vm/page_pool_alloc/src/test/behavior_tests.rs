// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral unit tests for `page_pool_alloc` DMA allocation, zeroing,
//! translation, and subview lifetime contracts.

use super::BiasedMapper;
use crate::Error;
use crate::PAGE_SIZE;
use crate::PagePool;
use crate::PoolSource;
use crate::TestMapper;
use crate::UnrestoredAllocations;
use inspect::Inspect;
use memory_range::MemoryRange;
use safeatomic::AtomicSliceOps;
use sparse_mmap::MappableRef;
use sparse_mmap::SparseMapping;
use std::sync::Arc;
use user_driver::DmaClient;
use user_driver::memory::MemoryBlock;
use vmcore::save_restore::SaveRestore;

const PAGE_LEN: usize = PAGE_SIZE as usize;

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

fn read_block(block: &MemoryBlock, offset: usize, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    block.read_at(offset, &mut bytes);
    bytes
}

fn read_alias(alias: &SparseMapping, offset: usize, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    alias.atomic_slice(offset, len).atomic_read(&mut bytes);
    bytes
}

fn find_block<'a>(blocks: &'a [MemoryBlock], pfns: &[u64]) -> &'a MemoryBlock {
    blocks.iter().find(|b| b.pfns() == pfns).unwrap()
}

fn assert_first_device_attached(attached: &[MemoryBlock]) {
    assert_eq!(attached.len(), 2);
    let mut expected = vec![0xa1; 2 * PAGE_LEN];
    expected[PAGE_LEN - 2..PAGE_LEN + 2].copy_from_slice(&[1, 0x81, 0xfe, 0xff]);
    assert_eq!(
        read_block(find_block(attached, &[2, 3]), 0, 2 * PAGE_LEN),
        expected
    );
    assert_eq!(
        read_block(find_block(attached, &[5]), 0, PAGE_LEN),
        vec![0xc3; PAGE_LEN]
    );
}

fn save_two_device_dma_snapshot(
    ranges: &[MemoryRange],
    mapper: Arc<TestMapper>,
) -> crate::save_restore::PagePoolState {
    let mut pool = PagePool::new(ranges, mapper).unwrap();
    let first = pool.allocator("first-device".into()).unwrap();
    let second = pool.allocator("second-device".into()).unwrap();
    let first_block = first.allocate_dma_buffer(2 * PAGE_LEN).unwrap();
    let second_block = second.allocate_dma_buffer(PAGE_LEN).unwrap();
    let first_tail = first.allocate_dma_buffer(PAGE_LEN).unwrap();
    first_block.as_slice().atomic_fill(0xa1);
    second_block.as_slice().atomic_fill(0xb2);
    first_tail.as_slice().atomic_fill(0xc3);
    first_block.write_at(PAGE_LEN - 2, &[1, 0x81, 0xfe, 0xff]);
    pool.save().unwrap()
}

// Test: Save two devices' DMA allocations, restore over the same backing, and
// attach pending buffers one device at a time.
// Expected: Each device receives only its original PFNs and exact bytes,
// repeated attachment is empty, and validation waits for every device.
#[test]
fn attaching_pending_dma_buffers_preserves_contents_and_device_ownership() {
    let mapper = Arc::new(TestMapper::new(10).unwrap());
    let ranges = [MemoryRange::from_4k_gpn_range(2..8)];
    let snapshot = save_two_device_dma_snapshot(&ranges, mapper.clone());
    let mut pool = PagePool::new(&ranges, mapper).unwrap();
    pool.restore(snapshot).unwrap();

    let first = pool.allocator("first-device".into()).unwrap();
    assert_first_device_attached(&first.attach_pending_buffers().unwrap());
    assert!(first.attach_pending_buffers().unwrap().is_empty());
    assert!(matches!(
        pool.validate_restore(false),
        Err(UnrestoredAllocations)
    ));

    let second = pool.allocator("second-device".into()).unwrap();
    let second_attached = second.attach_pending_buffers().unwrap();
    assert_eq!(second_attached.len(), 1);
    assert_eq!(second_attached[0].pfns(), &[4]);
    assert_eq!(
        read_block(&second_attached[0], 0, PAGE_LEN),
        vec![0xb2; PAGE_LEN]
    );
    pool.validate_restore(false).unwrap();
}

// Test: Allocate from pre-dirtied biased backing, modify bytes across a page
// boundary, then free and allocate again.
// Expected: Only allocated pages are zeroed, PFNs/size/bias are exact,
// cross-page writes reach the backing, and reused memory is sanitized.
#[test]
fn dma_allocations_zero_reused_memory_and_preserve_biased_mapping() {
    let mapper = TestMapper::new(12).unwrap();
    let alias = mapper.sparse_mapping();
    alias.atomic_slice(0, 12 * PAGE_LEN).atomic_fill(0xcc);
    let source = BiasedMapper::new(mapper, 16 * PAGE_SIZE);
    let pool = PagePool::new(&[MemoryRange::from_4k_gpn_range(2..6)], source).unwrap();
    let allocator = pool.allocator("dma-device".into()).unwrap();
    let block = allocator.allocate_dma_buffer(2 * PAGE_LEN).unwrap();
    assert_eq!(block.len(), 2 * PAGE_LEN);
    assert_eq!((block.pfns(), block.pfn_bias()), (&[18, 19][..], 16));
    assert_eq!(block.base() as usize % PAGE_LEN, 0);
    assert_eq!(read_block(&block, 0, 2 * PAGE_LEN), vec![0; 2 * PAGE_LEN]);
    assert_eq!(
        read_alias(&alias, 0, 2 * PAGE_LEN),
        vec![0xcc; 2 * PAGE_LEN]
    );
    assert_eq!(
        read_alias(&alias, 4 * PAGE_LEN, 8 * PAGE_LEN),
        vec![0xcc; 8 * PAGE_LEN]
    );
    block.write_at(PAGE_LEN - 2, &[0x80, 0, 0xfe, 0xff]);
    assert_eq!(
        read_alias(&alias, 3 * PAGE_LEN - 2, 4),
        [0x80, 0, 0xfe, 0xff]
    );
    drop(block);
    let reused = allocator.allocate_dma_buffer(2 * PAGE_LEN).unwrap();
    assert_eq!(reused.pfns(), &[18, 19]);
    assert_eq!(read_block(&reused, 0, 2 * PAGE_LEN), vec![0; 2 * PAGE_LEN]);
}

// Test: Keep a spawner after dropping its pool, allocate DMA memory, and
// retain only a small MemoryBlock view.
// Expected: The spawner stays usable; the view retains bytes and capacity
// until its final owner drops, after which all pages are reusable.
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
    let block = allocator.allocate_dma_buffer(2 * PAGE_LEN).unwrap();
    let view = block.subblock(PAGE_LEN - 2, 4);
    view.write_at(0, &[1, 0x81, 0xfe, 0xff]);
    assert_eq!(view.pfns(), &[1, 2]);
    drop(block);
    assert_eq!(read_block(&view, 0, 4), [1, 0x81, 0xfe, 0xff]);
    let error = allocator.allocate_dma_buffer(PAGE_LEN).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<Error>(),
        Some(Error::PagePoolOutOfMemory { size: 1, .. })
    ));
    drop(view);
    let replacement = allocator.allocate_dma_buffer(2 * PAGE_LEN).unwrap();
    assert_eq!(replacement.pfns(), &[1, 2]);
    assert_eq!(read_block(&replacement, PAGE_LEN - 2, 4), [0; 4]);
}

// Test: Request zero and non-page-multiple DMA lengths before filling the pool.
// Expected: Specific errors do not consume pages; the valid allocation still
// owns the entire pool.
#[test]
fn invalid_dma_lengths_do_not_consume_capacity() {
    let pool = PagePool::new(
        &[MemoryRange::from_4k_gpn_range(1..3)],
        TestMapper::new(4).unwrap(),
    )
    .unwrap();
    let allocator = pool.allocator("invalid-size-device".into()).unwrap();
    for len in [0, 1, PAGE_LEN - 1, PAGE_LEN + 1] {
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
    let entire_pool = allocator.allocate_dma_buffer(2 * PAGE_LEN).unwrap();
    assert_eq!(entire_pool.pfns(), &[1, 2]);
}

// Test: Request memory larger than either disjoint range, then allocate both
// ranges and write independent cross-page data.
// Expected: Allocation cannot bridge a physical hole; failure preserves
// capacity, buffers do not alias, and all hole bytes remain untouched.
#[test]
fn disjoint_dma_ranges_reject_cross_hole_allocations_without_consuming_capacity() {
    let mapper = TestMapper::new(8).unwrap();
    let alias = mapper.sparse_mapping();
    alias.atomic_slice(0, 8 * PAGE_LEN).atomic_fill(0xcc);
    let ranges = [
        MemoryRange::from_4k_gpn_range(1..3),
        MemoryRange::from_4k_gpn_range(5..7),
    ];
    let pool = PagePool::new(&ranges, mapper).unwrap();
    let allocator = pool.allocator("disjoint-device".into()).unwrap();
    let error = allocator.allocate_dma_buffer(3 * PAGE_LEN).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<Error>(),
        Some(Error::PagePoolOutOfMemory { size: 3, .. })
    ));
    let first = allocator.allocate_dma_buffer(2 * PAGE_LEN).unwrap();
    let second = allocator.allocate_dma_buffer(2 * PAGE_LEN).unwrap();
    let mut pfns = [first.pfns().to_vec(), second.pfns().to_vec()];
    pfns.sort();
    assert_eq!(pfns, [vec![1, 2], vec![5, 6]]);
    first.write_at(PAGE_LEN - 2, &[1, 0x81, 0xfe, 0xff]);
    second.write_at(PAGE_LEN - 2, &[7, 0x82, 0xfd, 0xfc]);
    assert_eq!(read_block(&first, PAGE_LEN - 2, 4), [1, 0x81, 0xfe, 0xff]);
    assert_eq!(read_block(&second, PAGE_LEN - 2, 4), [7, 0x82, 0xfd, 0xfc]);
    assert_eq!(
        read_alias(&alias, 3 * PAGE_LEN, 2 * PAGE_LEN),
        vec![0xcc; 2 * PAGE_LEN]
    );
}

// Test: Allocate biased guest PFNs through a source with a distinct offset.
// Expected: PFNs retain guest identity while writes and zeroing affect only
// the translated backing pages, not neighboring pages.
#[test]
fn translated_pool_source_preserves_guest_pfns_and_exact_backing_bytes() {
    let mapper = TestMapper::new(6).unwrap();
    let alias = mapper.sparse_mapping();
    alias.atomic_slice(0, 6 * PAGE_LEN).atomic_fill(0xcc);
    let source = BiasedMapper::new(
        OffsetMapper {
            mapper,
            origin: 14 * PAGE_SIZE,
        },
        32 * PAGE_SIZE,
    );
    let pool = PagePool::new(&[MemoryRange::from_4k_gpn_range(16..18)], source).unwrap();
    let allocator = pool.allocator("translated".into()).unwrap();
    let block = allocator.allocate_dma_buffer(2 * PAGE_LEN).unwrap();
    assert_eq!((block.pfns(), block.pfn_bias()), (&[48, 49][..], 32));
    assert_eq!(read_block(&block, 0, block.len()), vec![0; block.len()]);
    let pattern: Vec<_> = (0..block.len()).map(|i| (i % 251) as u8).collect();
    block.write_at(0, &pattern);
    let mut expected = vec![0xcc; 6 * PAGE_LEN];
    expected[2 * PAGE_LEN..4 * PAGE_LEN].copy_from_slice(&pattern);
    assert_eq!(read_alias(&alias, 0, 6 * PAGE_LEN), expected);
}
