// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::task::Context;
use std::task::Poll;
use std::task::Wake;
use std::task::Waker;
use test_with_tracing::test;

const GUARD_BYTE: u8 = 0x5a;
const LOCK_GUARD_BYTE: u8 = 0xa7;
const ZERO_OP_FILL: u8 = 0x99;
const REJECTED_BYTE: u8 = 0xee;
const SECTOR_SIZE: usize = 512;
const DOUBLE_SECTOR_SIZE: usize = 1024;
const SAMPLE_BYTES: [u8; 4] = [0x27, 0x81, 0xff, GUARD_BYTE];
const PATCH_BYTE_A: u8 = 0xe3;
const PATCH_BYTE_B: u8 = 0x19;
const LOCK_START_OFFSET: usize = 3;
const LOCK_TAIL_MARGIN: usize = 6;

#[derive(Default)]
struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn make_waker_flag() -> (Arc<WakeFlag>, Waker) {
    let flag = Arc::new(WakeFlag::default());
    let waker = Waker::from(flag.clone());
    (flag, waker)
}

fn allocated_memory_with_fill(pages: usize, fill: u8) -> (GuestMemory, Vec<u8>) {
    let memory = GuestMemory::allocate(pages * PAGE_SIZE);
    let expected = vec![fill; pages * PAGE_SIZE];
    memory.write_at(0, &expected).unwrap();
    (memory, expected)
}

fn assert_guest_bytes(memory: &GuestMemory, expected: &[u8]) {
    let mut actual = vec![0; expected.len()];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
}

fn acquire_ready(
    tracker: &BounceBufferTracker,
    size: usize,
    thread: usize,
) -> TrackedBounceBuffer<'_> {
    let mut acquire = pin!(tracker.acquire_bounce_buffers(size, thread));
    let Poll::Ready(buffer) = acquire
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("available bounce budget must admit the request");
    };
    buffer
}

fn load_atomic_slice(slice: &[AtomicU8]) -> Vec<u8> {
    slice.iter().map(|b| b.load(Ordering::Relaxed)).collect()
}

fn assert_out_of_range(writer: &mut impl MemoryWrite, remaining: usize, requested: usize) {
    let payload = vec![REJECTED_BYTE; requested];
    assert!(matches!(
        writer.write(&payload),
        Err(AccessError::OutOfRange(r, n)) if r == remaining && n == requested
    ));
    assert!(matches!(
        writer.fill(REJECTED_BYTE, requested),
        Err(AccessError::OutOfRange(r, n)) if r == remaining && n == requested
    ));
}

// Test: Mix sequential writes, fills, and empty operations across scattered
//       guest pages.
// Expected: Bytes land in descriptor order across both pages and all
//       neighboring guest guard bytes remain unchanged.
#[test]
fn writer_mixed_writes_and_fills_across_scattered_pages() {
    let (memory, mut expected) = allocated_memory_with_fill(3, GUARD_BYTE);
    let owned = OwnedRequestBuffers::new_unaligned(&[2, 0], PAGE_SIZE - 2, 6);
    let buffers = owned.buffer(&memory);
    let mut writer = buffers.writer();

    assert_eq!(writer.len(), 6);
    writer.write(&[]).unwrap();
    writer.fill(ZERO_OP_FILL, 0).unwrap();
    writer.write(&[SAMPLE_BYTES[1], SAMPLE_BYTES[0]]).unwrap();
    writer.fill(PATCH_BYTE_A, 1).unwrap();
    writer.write(&[SAMPLE_BYTES[2]]).unwrap();
    writer.fill(PATCH_BYTE_B, 2).unwrap();
    writer.write(&[]).unwrap();
    writer.fill(ZERO_OP_FILL, 0).unwrap();
    assert_eq!(buffers.len(), 6);

    expected[3 * PAGE_SIZE - 2..].copy_from_slice(&[SAMPLE_BYTES[1], SAMPLE_BYTES[0]]);
    expected[..4].copy_from_slice(&[PATCH_BYTE_A, SAMPLE_BYTES[2], PATCH_BYTE_B, PATCH_BYTE_B]);
    assert_guest_bytes(&memory, &expected);
}

// Test: Issue oversized writes and fills before any write, mid-stream, and
//       after exhausting a scattered request writer.
// Expected: Each oversized operation returns OutOfRange with exact remaining
//       capacity and leaves guest bytes and the writer cursor untouched.
#[test]
fn writer_rejects_oversized_writes_and_fills_without_advancing() {
    let (memory, mut expected) = allocated_memory_with_fill(3, GUARD_BYTE);
    let owned = OwnedRequestBuffers::new_unaligned(&[2, 0], PAGE_SIZE - 2, 6);
    let buffers = owned.buffer(&memory);
    let mut writer = buffers.writer();

    assert_out_of_range(&mut writer, 6, 7);
    assert_guest_bytes(&memory, &expected);

    writer.write(&[SAMPLE_BYTES[1], SAMPLE_BYTES[0]]).unwrap();
    writer.fill(PATCH_BYTE_A, 1).unwrap();
    assert_out_of_range(&mut writer, 3, 4);

    writer.fill(PATCH_BYTE_B, 3).unwrap();
    assert_out_of_range(&mut writer, 0, 1);

    expected[3 * PAGE_SIZE - 2..].copy_from_slice(&[SAMPLE_BYTES[1], SAMPLE_BYTES[0]]);
    expected[..4].copy_from_slice(&[PATCH_BYTE_A, PATCH_BYTE_B, PATCH_BYTE_B, PATCH_BYTE_B]);
    assert_guest_bytes(&memory, &expected);
}

// Test: Attempt writes and fills through read-only requests at both valid and
//       unmapped offsets.
// Expected: Read-only writers report zero length, accept empty operations, and
//       return ReadOnly ahead of guest-memory faults without touching RAM.
#[test]
fn writer_read_only_precedes_memory_errors() {
    let (memory, expected) = allocated_memory_with_fill(1, GUARD_BYTE);

    for offset in [17usize, PAGE_SIZE + 17] {
        let owned = OwnedRequestBuffers::linear(offset as u64, 4, false);
        let buffers = owned.buffer(&memory);
        let mut writer = buffers.writer();
        assert_eq!(writer.len(), 0);
        writer.write(&[]).unwrap();
        writer.fill(SAMPLE_BYTES[0], 0).unwrap();
        assert!(matches!(
            writer.write(&[SAMPLE_BYTES[1]]),
            Err(AccessError::ReadOnly)
        ));
        assert!(matches!(
            writer.fill(SAMPLE_BYTES[0], 1),
            Err(AccessError::ReadOnly)
        ));
    }
    assert_guest_bytes(&memory, &expected);
}

// Test: Attempt empty and non-empty writes and fills through a writable
//       request pointing at an unmapped guest page.
// Expected: Empty operations succeed, non-empty operations fail with Memory,
//       and mapped guest memory remains untouched.
#[test]
fn writer_unmapped_page_returns_memory_error() {
    let (memory, expected) = allocated_memory_with_fill(1, GUARD_BYTE);
    let owned = OwnedRequestBuffers::new_unaligned(&[1], 0, 4);
    let buffers = owned.buffer(&memory);
    let mut writer = buffers.writer();

    assert_eq!(writer.len(), 4);
    writer.write(&[]).unwrap();
    writer.fill(SAMPLE_BYTES[0], 0).unwrap();
    assert!(matches!(
        writer.write(&[SAMPLE_BYTES[1]]),
        Err(AccessError::Memory(_))
    ));
    assert!(matches!(
        writer.fill(SAMPLE_BYTES[0], 1),
        Err(AccessError::Memory(_))
    ));
    assert_guest_bytes(&memory, &expected);
}

// Test: Wrap an interior slice of atomic bytes with IoBuffer::new and mutate
//       an element through the wrapper.
// Expected: Pointer, length, and reads match the slice bounds, and mutation
//       updates the backing byte without affecting neighbors.
#[test]
fn io_buffer_new_preserves_slice_bounds_and_aliasing() {
    let bytes = SAMPLE_BYTES.map(AtomicU8::new);
    let direct = IoBuffer::new(&bytes[1..3]);

    assert_eq!(direct.as_ptr(), bytes[1..].as_ptr());
    assert_eq!(direct.len(), 2);
    assert_eq!(
        load_atomic_slice(&direct),
        [SAMPLE_BYTES[1], SAMPLE_BYTES[2]]
    );

    direct[1].store(PATCH_BYTE_A, Ordering::Relaxed);
    assert_eq!(
        load_atomic_slice(&bytes),
        [
            SAMPLE_BYTES[0],
            SAMPLE_BYTES[1],
            PATCH_BYTE_A,
            SAMPLE_BYTES[3]
        ]
    );
}

// Test: Reinterpret non-empty out-of-order and empty AtomicIoVec descriptors
//       via IoBuffer::from_io_vecs and IoBuffer::from_io_vec.
// Expected: Descriptor lengths and ordering match, and writes through a view
//       alias the underlying atomic storage.
#[test]
fn io_buffer_from_io_vecs_preserves_descriptors_and_aliasing() {
    let bytes = SAMPLE_BYTES.map(AtomicU8::new);
    let descriptors = [
        AtomicIoVec::from(&bytes[2..3]),
        AtomicIoVec::from(&bytes[..1]),
        AtomicIoVec::from(&bytes[4..]),
    ];

    // SAFETY: Each descriptor references a live slice of `bytes`.
    let views = unsafe { IoBuffer::from_io_vecs(&descriptors) };
    let lens: Vec<usize> = views.iter().map(|v| v.len()).collect();
    assert_eq!(lens, [1, 1, 0]);
    let flat: Vec<u8> = views.iter().flat_map(|v| load_atomic_slice(v)).collect();
    assert_eq!(flat, [SAMPLE_BYTES[2], SAMPLE_BYTES[0]]);

    // SAFETY: The first descriptor references live `bytes[2]`.
    let single = unsafe { IoBuffer::from_io_vec(&descriptors[0]) };
    single[0].store(PATCH_BYTE_B, Ordering::Relaxed);
    let mut expected = SAMPLE_BYTES;
    expected[2] = PATCH_BYTE_B;
    assert_eq!(load_atomic_slice(&bytes), expected);
}

// Test: Check alignment when offset, length, or page granularity is the
//       limiting factor for a direct IO request.
// Expected: Misaligned offset or length rejects direct IO, and alignment
//       larger than PAGE_SIZE is rejected even for multi-page ranges.
#[test]
fn request_alignment_checks_offset_length_and_page_granularity() {
    let memory = GuestMemory::allocate(2 * PAGE_SIZE);
    for (offset, len, alignment, expected) in [
        (0, 2 * PAGE_SIZE, PAGE_SIZE, true),
        (0, 2 * PAGE_SIZE, 2 * PAGE_SIZE, false),
        (SECTOR_SIZE, DOUBLE_SECTOR_SIZE, SECTOR_SIZE, true),
        (SECTOR_SIZE, DOUBLE_SECTOR_SIZE, DOUBLE_SECTOR_SIZE, false),
        (0, SECTOR_SIZE, DOUBLE_SECTOR_SIZE, false),
    ] {
        let owned = OwnedRequestBuffers::new_unaligned(&[0, 1], offset, len);
        assert_eq!(
            owned.buffer(&memory).is_aligned(alignment),
            expected,
            "offset={offset}, len={len}, alignment={alignment}"
        );
    }
}

// Test: Write a subrange across out-of-order guest pages and inspect metadata.
// Expected: Subrange length, empty check, guest-memory identity, alignment,
//       descriptor order, and surrounding guard bytes are all preserved.
#[test]
fn scatter_subrange_preserves_order_and_guard_bytes() {
    let (memory, mut expected) = allocated_memory_with_fill(3, GUARD_BYTE);
    let owned = OwnedRequestBuffers::new_unaligned(&[2, 0], PAGE_SIZE - 2, 4);
    assert_eq!(owned.len(), 4);
    let buffers = owned.buffer(&memory);
    assert!(buffers.is_aligned(2));
    assert!(!buffers.is_aligned(4));

    let subrange = buffers.subrange(1, 2);
    assert_eq!(subrange.len(), 2);
    assert!(!subrange.is_empty());
    assert!(std::ptr::eq(subrange.guest_memory(), &memory));
    assert!(subrange.is_aligned(1));
    assert!(!subrange.is_aligned(2));
    assert!(!subrange.is_aligned(PAGE_SIZE));

    subrange
        .writer()
        .write(&[SAMPLE_BYTES[1], SAMPLE_BYTES[2]])
        .unwrap();
    expected[3 * PAGE_SIZE - 1] = SAMPLE_BYTES[1];
    expected[0] = SAMPLE_BYTES[2];
    assert_guest_bytes(&memory, &expected);
    assert!(buffers.subrange(4, 0).is_empty());
}

// Test: Create a read-only view over a scattered subrange after writing data.
// Expected: Write locks and writer writes fail with ReadOnly while reader
//       returns the exact scattered bytes.
#[test]
fn scatter_subrange_read_only_enforces_permissions() {
    let (memory, _) = allocated_memory_with_fill(3, GUARD_BYTE);
    let owned = OwnedRequestBuffers::new_unaligned(&[2, 0], PAGE_SIZE - 2, 4);
    let buffers = owned.buffer(&memory);
    buffers
        .subrange(1, 2)
        .writer()
        .write(&[SAMPLE_BYTES[1], SAMPLE_BYTES[2]])
        .unwrap();

    let read_only = RequestBuffers::new(&memory, buffers.range(), false).subrange(1, 2);
    assert!(matches!(read_only.lock(true), Err(AccessError::ReadOnly)));
    assert!(matches!(
        read_only.writer().write(&[1, 2]),
        Err(AccessError::ReadOnly)
    ));
    let mut selected = [0; 2];
    read_only.reader().read(&mut selected).unwrap();
    assert_eq!(selected, [SAMPLE_BYTES[1], SAMPLE_BYTES[2]]);
}

// Test: Lock non-adjacent partial pages with inline capacity 1 and write
//       distinct values through each returned IO descriptor.
// Expected: Descriptor count and per-page spans match the exact offsets and
//       all untouched guest bytes retain the guard fill.
#[test]
fn lock_with_capacity_writes_exact_descriptor_bounds() {
    let page_count = 3;
    let (memory, mut expected) = allocated_memory_with_fill(page_count * 2, LOCK_GUARD_BYTE);
    let gpns: Vec<u64> = (0..page_count).map(|p| (p * 2) as u64).collect();
    let length = page_count * PAGE_SIZE - LOCK_START_OFFSET - LOCK_TAIL_MARGIN;
    let owned = OwnedRequestBuffers::new_unaligned(&gpns, LOCK_START_OFFSET, length);
    let buffers = owned.buffer(&memory);
    let locked = buffers.lock_with_capacity::<1>(true).unwrap();

    assert_eq!(locked.io_vecs().len(), page_count);
    for (index, vec) in locked.io_vecs().iter().enumerate() {
        let start = if index == 0 { LOCK_START_OFFSET } else { 0 };
        let end = if index + 1 == page_count {
            PAGE_SIZE - LOCK_TAIL_MARGIN
        } else {
            PAGE_SIZE
        };
        assert_eq!(vec.len(), end - start);
        let value = index as u8 + 1;
        for byte in vec.iter() {
            byte.store(value, Ordering::Relaxed);
        }
        let page = index * 2 * PAGE_SIZE;
        expected[page + start..page + end].fill(value);
    }
    assert_guest_bytes(&memory, &expected);
}

// Test: Exhaust a two-page per-thread budget with a PAGE_SIZE + 1 request,
//       acquire/drop on another thread, then release the first thread's hold.
// Expected: Partial pages round up, threads stay isolated without spurious
//       wakeups, and dropping the held buffer wakes and grants the waiter.
#[test]
fn bounce_budget_rounds_pages_and_isolates_threads() {
    let tracker = BounceBufferTracker::new(2, 2);
    let mut held = acquire_ready(&tracker, PAGE_SIZE + 1, 0);
    assert_eq!(held.buffer.as_mut_bytes().len(), PAGE_SIZE + 1);
    assert!(held.buffer.as_mut_bytes().iter().all(|&byte| byte == 0));

    let (notified, waker) = make_waker_flag();
    let mut context = Context::from_waker(&waker);
    let mut waiting = pin!(tracker.acquire_bounce_buffers(1, 0));
    assert!(waiting.as_mut().poll(&mut context).is_pending());

    let independent = acquire_ready(&tracker, 2 * PAGE_SIZE, 1);
    drop(independent);
    assert!(!notified.0.load(Ordering::Relaxed));

    drop(held);
    assert!(notified.0.load(Ordering::Relaxed));
    let Poll::Ready(mut granted) = waiting.as_mut().poll(&mut context) else {
        panic!("released pages must satisfy the pending request");
    };
    assert_eq!(granted.buffer.as_mut_bytes(), &[0]);
}

// Test: Acquire the full two-page budget, park an excess request, then drop
//       held buffers in sequence.
// Expected: Excess requests stay pending while full capacity is held and
//       complete once reclaimed, restoring the full budget afterward.
#[test]
fn bounce_budget_reclaims_full_capacity_on_drop() {
    let tracker = BounceBufferTracker::new(2, 1);
    let held = acquire_ready(&tracker, 2 * PAGE_SIZE, 0);
    let mut excess = pin!(tracker.acquire_bounce_buffers(1, 0));
    let mut context = Context::from_waker(Waker::noop());
    assert!(excess.as_mut().poll(&mut context).is_pending());

    drop(held);
    let Poll::Ready(granted) = excess.as_mut().poll(&mut context) else {
        panic!("reclaimed pages must satisfy the pending request");
    };
    drop(granted);
    let restored = acquire_ready(&tracker, 2 * PAGE_SIZE, 0);
    assert_eq!(restored.buffer.io_vecs()[0].len(), 2 * PAGE_SIZE);
}

// Test: Cancel one of two pending waiters on an exhausted tracker and release
//       the held bounce buffer.
// Expected: Cancelling one waiter leaks no wakeup or budget, and the
//       surviving waiter receives the released capacity.
#[test]
fn bounce_budget_cancellation_preserves_waiters() {
    let tracker = BounceBufferTracker::new(1, 1);
    let (notified, waker) = make_waker_flag();
    let mut context = Context::from_waker(&waker);
    let held = acquire_ready(&tracker, PAGE_SIZE, 0);

    let mut cancelled = Box::pin(tracker.acquire_bounce_buffers(1, 0));
    let mut survivor = pin!(tracker.acquire_bounce_buffers(1, 0));
    assert!(cancelled.as_mut().poll(&mut context).is_pending());
    assert!(survivor.as_mut().poll(&mut context).is_pending());

    drop(cancelled);
    drop(held);
    assert!(notified.0.load(Ordering::Relaxed));
    assert!(survivor.as_mut().poll(&mut context).is_ready());
}

// Test: Park an oversized allocation request alongside a smaller request that
//       fits in the available page budget, then cancel the oversized request.
// Expected: The oversized waiter does not block or reserve capacity for the
//       smaller request, and the full budget remains reusable afterward.
#[test]
fn bounce_budget_oversized_waiter_does_not_block_smaller_request() {
    let tracker = BounceBufferTracker::new(1, 1);
    let mut context = Context::from_waker(Waker::noop());

    let mut oversized = Box::pin(tracker.acquire_bounce_buffers(PAGE_SIZE + 1, 0));
    assert!(oversized.as_mut().poll(&mut context).is_pending());

    let held = acquire_ready(&tracker, PAGE_SIZE, 0);
    assert!(oversized.as_mut().poll(&mut context).is_pending());
    drop(oversized);
    drop(held);

    let restored = acquire_ready(&tracker, PAGE_SIZE, 0);
    assert_eq!(restored.buffer.io_vecs()[0].len(), PAGE_SIZE);
}

// IGNORED: Confirmed linear-range page underallocation; no fix authorized.
// Test: Build two-byte linear ranges before and across a page boundary.
// Expected: Both ranges construct and read exact bytes, including both
//       physical pages for the crossing range.
#[test]
#[ignore = "product bug: linear page count omits starting offset and crossing buffer panics"]
fn linear_unaligned_cross_page_range_preserves_both_bytes() {
    let memory = GuestMemory::allocate(2 * PAGE_SIZE);
    memory
        .write_at((PAGE_SIZE - 2) as u64, &SAMPLE_BYTES[..3])
        .unwrap();
    for (offset, expected) in [
        (PAGE_SIZE - 2, [SAMPLE_BYTES[0], SAMPLE_BYTES[1]]),
        (PAGE_SIZE - 1, [SAMPLE_BYTES[1], SAMPLE_BYTES[2]]),
    ] {
        let owned = OwnedRequestBuffers::linear(offset as u64, 2, false);
        let buffers = owned.buffer(&memory);
        let mut actual = [0; 2];
        buffers.reader().read(&mut actual).unwrap();
        assert_eq!(actual, expected);
    }
}

// IGNORED: Confirmed stale writer length snapshot; no fix authorized.
// Test: Partially fill a writable request, then inspect remaining writer len.
// Expected: MemoryWrite::len reflects remaining bytes after partial fills.
#[test]
#[ignore = "product bug: PermissionedMemoryWriter::len returns initial range length"]
fn writer_len_tracks_remaining_space_after_partial_fill() {
    let memory = GuestMemory::allocate(PAGE_SIZE);
    let owned = OwnedRequestBuffers::linear(7, 5, true);
    let buffers = owned.buffer(&memory);
    let mut writer = buffers.writer();
    writer.fill(SAMPLE_BYTES[0], 2).unwrap();
    assert_eq!(writer.len(), 3);
}
