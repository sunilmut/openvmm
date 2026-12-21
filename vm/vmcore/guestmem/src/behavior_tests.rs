// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional guest memory range, stream, locking, fallback, and bitmap tests.

use super::*;
use parking_lot::Mutex;
use sparse_mmap::SparseMapping;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;
use test_with_tracing::test;

mod reference_tests;

const SIZE_1MB: usize = 0x100000;

#[derive(Debug, PartialEq, Eq)]
enum LockOperation {
    Lock(Vec<u64>),
    Unlock(Vec<u64>),
}

struct RecordingLockMapping {
    mapping: SparseMapping,
    operations: Mutex<Vec<LockOperation>>,
}

impl RecordingLockMapping {
    fn new(size: usize) -> Self {
        let mapping = SparseMapping::new(size).unwrap();
        mapping.alloc(0, size).unwrap();
        Self {
            mapping,
            operations: Mutex::new(Vec::new()),
        }
    }

    fn take_operations(&self) -> Vec<LockOperation> {
        std::mem::take(&mut *self.operations.lock())
    }
}

// SAFETY: SparseMapping remains allocated for its full reported address range.
unsafe impl GuestMemoryAccess for RecordingLockMapping {
    fn mapping(&self) -> Option<NonNull<u8>> {
        NonNull::new(self.mapping.as_ptr().cast())
    }

    fn max_address(&self) -> u64 {
        self.mapping.len() as u64
    }

    fn supports_kernel_lock(&self) -> bool {
        true
    }

    fn supports_user_lock(&self) -> bool {
        true
    }

    fn lock_kernel_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.operations
            .lock()
            .push(LockOperation::Lock(gpns.to_vec()));
        Ok(true)
    }

    fn lock_user_gpns(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.operations
            .lock()
            .push(LockOperation::Lock(gpns.to_vec()));
        Ok(true)
    }

    fn unlock_gpns(&self, gpns: &[u64]) {
        self.operations
            .lock()
            .push(LockOperation::Unlock(gpns.to_vec()));
    }
}

struct TestMapping {
    mapping: SparseMapping,
    #[cfg(feature = "bitmap")]
    bitmap: Option<Vec<u8>>,
}

// SAFETY: SparseMapping reserves the full reported range for its lifetime, and
// any bitmap buffer is immutable heap storage covering every page.
unsafe impl GuestMemoryAccess for TestMapping {
    fn mapping(&self) -> Option<NonNull<u8>> {
        NonNull::new(self.mapping.as_ptr().cast())
    }

    fn max_address(&self) -> u64 {
        self.mapping.len() as u64
    }

    #[cfg(feature = "bitmap")]
    fn access_bitmap(&self) -> Option<BitmapInfo> {
        self.bitmap.as_ref().map(|bm| BitmapInfo {
            read_bitmap: NonNull::new(bm.as_ptr().cast_mut()).unwrap(),
            write_bitmap: NonNull::new(bm.as_ptr().cast_mut()).unwrap(),
            bit_offset: 0,
        })
    }
}

fn create_sparse_mapping() -> TestMapping {
    let mapping = SparseMapping::new(SIZE_1MB * 4).unwrap();
    mapping.alloc(0, SIZE_1MB).unwrap();
    mapping.alloc(2 * SIZE_1MB, SIZE_1MB).unwrap();
    mapping
        .alloc(3 * SIZE_1MB + PAGE_SIZE, SIZE_1MB - PAGE_SIZE)
        .unwrap();
    TestMapping {
        mapping,
        #[cfg(feature = "bitmap")]
        bitmap: None,
    }
}

// Test: Copy a range with out-of-order pages and partial head and tail pages.
// Expected: Declared page order determines bytes and guard bytes stay intact.
#[test]
fn scattered_range_preserves_page_order_and_guards() {
    let memory = GuestMemory::allocate(PAGE_SIZE * 4);
    memory.fill_at(0, 0xa5, PAGE_SIZE * 4).unwrap();
    let pages = [2, 0, 3];
    let range = PagedRange::new(PAGE_SIZE - 3, PAGE_SIZE + 8, &pages).unwrap();
    let payload: Vec<_> = (0..PAGE_SIZE + 8).map(|i| i as u8).collect();
    memory.write_range(&range, &payload).unwrap();
    let mut expected = vec![0xa5; PAGE_SIZE * 4];
    expected[PAGE_SIZE * 3 - 3..PAGE_SIZE * 3].copy_from_slice(&payload[..3]);
    expected[..PAGE_SIZE].copy_from_slice(&payload[3..PAGE_SIZE + 3]);
    expected[PAGE_SIZE * 3..PAGE_SIZE * 3 + 5].copy_from_slice(&payload[PAGE_SIZE + 3..]);
    let mut actual = vec![0; expected.len()];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
    let mut gathered = vec![0; payload.len()];
    memory.read_range(&range, &mut gathered).unwrap();
    assert_eq!(gathered, payload);
    for value in [0x6b, 0] {
        if value == 0 {
            memory.zero_range(&range).unwrap();
        } else {
            memory.fill_range(&range, value).unwrap();
        }
        expected[PAGE_SIZE * 3 - 3..PAGE_SIZE * 3].fill(value);
        expected[..PAGE_SIZE].fill(value);
        expected[PAGE_SIZE * 3..PAGE_SIZE * 3 + 5].fill(value);
        memory.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, expected);
    }
}

fn assert_contiguous_atomic_copy(
    memory: &GuestMemory,
    source: &[AtomicU8; 7],
    expected: &mut [u8],
) {
    memory
        .write_from_atomic(PAGE_SIZE64 - 2, &source[1..6])
        .unwrap();
    let dest = [0xa5; 7].map(AtomicU8::new);
    memory.read_to_atomic(PAGE_SIZE64 - 2, &dest[1..6]).unwrap();
    assert_eq!(dest.map(AtomicU8::into_inner), [0xa5, 1, 2, 3, 4, 5, 0xa5]);
    assert_eq!(
        memory.read_plain::<[u8; 7]>(PAGE_SIZE64 - 3).unwrap(),
        [0xa5, 1, 2, 3, 4, 5, 0xa5]
    );
    expected[PAGE_SIZE - 2..PAGE_SIZE + 3].copy_from_slice(&[1, 2, 3, 4, 5]);
    let mut actual = vec![0; expected.len()];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
}

// Test: Copy atomic buffers through scattered and contiguous memory APIs.
// Expected: Atomic copies preserve page order and leave guard bytes intact.
#[test]
fn atomic_copies_preserve_scattered_order_and_guards() {
    let memory = GuestMemory::allocate(PAGE_SIZE * 3);
    memory.fill_at(0, 0xa5, PAGE_SIZE * 3).unwrap();
    let pages = [2, 0];
    let range = PagedRange::new(PAGE_SIZE - 2, 5, &pages).unwrap();
    let source = [0xcc, 1, 2, 3, 4, 5, 0xdd].map(AtomicU8::new);
    memory
        .write_range_from_atomic(&range, &source[1..6])
        .unwrap();
    let dest = [0xa5; 7].map(AtomicU8::new);
    memory.read_range_to_atomic(&range, &dest[1..6]).unwrap();
    assert_eq!(dest.map(AtomicU8::into_inner), [0xa5, 1, 2, 3, 4, 5, 0xa5]);
    let mut expected = vec![0xa5; PAGE_SIZE * 3];
    expected[PAGE_SIZE * 3 - 2..].copy_from_slice(&[1, 2]);
    expected[..3].copy_from_slice(&[3, 4, 5]);
    let mut actual = vec![0; expected.len()];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
    assert_contiguous_atomic_copy(&memory, &source, &mut expected);
    assert_eq!(
        source.map(AtomicU8::into_inner),
        [0xcc, 1, 2, 3, 4, 5, 0xdd]
    );
}

// Test: Borrow and recover heap memory while clones exist and after drop.
// Expected: Mutable ownership requires uniqueness and data survives recovery.
#[test]
fn allocated_memory_respects_shared_ownership() {
    let mut memory = GuestMemory::allocate(1);
    memory.inner_buf_mut().unwrap()[0] = 0x5a;
    assert!(memory.inner_buf().unwrap().len() >= PAGE_SIZE);
    let clone = memory.clone();
    assert!(memory.inner_buf_mut().is_none());
    let mut memory = memory.into_inner_buf().unwrap_err();
    assert_eq!(clone.read_plain::<u8>(0).unwrap(), 0x5a);
    drop(clone);
    memory.inner_buf_mut().unwrap()[1] = 0x6b;
    let heap = memory.into_inner_buf().unwrap();
    assert_eq!(
        (
            heap[0].load(Ordering::Relaxed),
            heap[1].load(Ordering::Relaxed)
        ),
        (0x5a, 0x6b)
    );
    let mut external = GuestMemory::new("external", heap);
    assert!(external.inner_buf().is_none() && external.inner_buf_mut().is_none());
    let external = external.into_inner_buf().unwrap_err();
    assert_eq!(
        external.read_plain::<u16>(0).unwrap(),
        u16::from_ne_bytes([0x5a, 0x6b])
    );
}

fn assert_out_of_range<T: Debug>(res: Result<T, GuestMemoryError>) {
    assert_eq!(res.unwrap_err().kind(), GuestMemoryErrorKind::OutOfRange);
}

// Test: Write through nested views and attempt accesses outside their bounds.
// Expected: Offsets compose, out-of-bounds fail, and surrounding guards hold.
#[test]
fn nested_subranges_constrain_visible_memory() {
    let memory = GuestMemory::allocate(PAGE_SIZE * 3);
    memory.fill_at(0, 0xa5, PAGE_SIZE * 3).unwrap();
    let outer = memory
        .subrange(PAGE_SIZE64 - 1, PAGE_SIZE64 + 2, false)
        .unwrap();
    let inner = outer.lockable_subrange(1, PAGE_SIZE64).unwrap();
    inner.fill_at(0, 0x7b, PAGE_SIZE).unwrap();
    assert_eq!(memory.read_plain::<u8>(PAGE_SIZE64 - 1).unwrap(), 0xa5);
    assert_eq!(memory.read_plain::<u8>(PAGE_SIZE64).unwrap(), 0x7b);
    assert_eq!(memory.read_plain::<u8>(PAGE_SIZE64 * 2 - 1).unwrap(), 0x7b);
    assert_eq!(memory.read_plain::<u8>(PAGE_SIZE64 * 2).unwrap(), 0xa5);
    for address in [PAGE_SIZE64, u64::MAX] {
        assert_out_of_range(inner.read_plain::<u8>(address));
        assert_out_of_range(inner.write_plain(address, &0u8));
        assert_out_of_range(inner.fill_at(address, 0, 1));
    }
    assert_out_of_range(inner.subrange(PAGE_SIZE64, 1, false));
    assert_out_of_range(inner.subrange(u64::MAX, 2, false));
}

// Test: Submit invalid multi-region granularities, sizes, and counts.
// Expected: Each invalid layout returns its specific MultiRegionError variant.
#[test]
fn invalid_multi_region_layouts_return_errors() {
    let empty = || Vec::<Option<AlignedHeapMemory>>::new();
    assert!(matches!(
        GuestMemory::new_multi_region("layout", 3, empty()),
        Err(MultiRegionError::NotPowerOfTwo(3))
    ));
    assert!(matches!(
        GuestMemory::new_multi_region("layout", 1, empty()),
        Err(MultiRegionError::RegionSizeTooSmall(1))
    ));
    let oversized = vec![Some(AlignedHeapMemory::new(PAGE_SIZE * 2))];
    assert!(matches!(
        GuestMemory::new_multi_region("layout", PAGE_SIZE64, oversized),
        Err(MultiRegionError::BackingTooLarge { .. })
    ));
    let too_many = vec![None::<AlignedHeapMemory>, None, None];
    assert!(matches!(
        GuestMemory::new_multi_region("layout", 1 << 62, too_many),
        Err(MultiRegionError::TooManyRegions { .. })
    ));
}

fn check_stream_cursors(mut reader: impl MemoryRead, mut writer: impl MemoryWrite) {
    assert_eq!(writer.len(), 12);
    assert!(matches!(
        writer.write(&[0; 13]),
        Err(AccessError::OutOfRange(12, 13))
    ));
    assert_eq!(writer.len(), 12);
    writer.write(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    assert_eq!(writer.len(), 4);
    assert!(matches!(
        writer.fill(0, 5),
        Err(AccessError::OutOfRange(4, 5))
    ));
    assert_eq!(writer.len(), 4);
    writer.fill(0x6b, 4).unwrap();
    assert_eq!(writer.len(), 0);
    writer.write(&[]).unwrap();
    writer.fill(0, 0).unwrap();
    assert!(matches!(
        reader.read(&mut [0; 13]),
        Err(AccessError::OutOfRange(12, 13))
    ));
    assert!(matches!(
        reader.skip(13),
        Err(AccessError::OutOfRange(12, 13))
    ));
    assert_eq!(reader.len(), 12);
    let mut prefix = [0; 4];
    reader.read(&mut prefix).unwrap();
    assert_eq!(prefix, [1, 2, 3, 4]);
    reader.skip(2).unwrap();
    assert_eq!(reader.len(), 6);
    let mut suffix = [0; 6];
    reader.read(&mut suffix).unwrap();
    assert_eq!(suffix, [7, 8, 0x6b, 0x6b, 0x6b, 0x6b]);
    assert_eq!(reader.len(), 0);
    reader.read(&mut []).unwrap();
    reader.skip(0).unwrap();
}

// Test: Stream across a scattered page boundary and reject overlong accesses.
// Expected: Only valid operations advance the cursor and data stays ordered.
#[test]
fn single_range_streams_preserve_cursor_and_data() {
    use crate::ranges::GuestMemoryView;
    let memory = GuestMemory::allocate(PAGE_SIZE * 3);
    memory.fill_at(0, 0xa5, PAGE_SIZE * 3).unwrap();
    let pages = [0, 2];
    let range = PagedRange::new(PAGE_SIZE - 3, 12, &pages).unwrap();
    check_stream_cursors(range.reader(&memory), range.writer(&memory));
    assert_eq!(
        memory.read_plain::<[u8; 3]>(PAGE_SIZE64 - 3).unwrap(),
        [1, 2, 3]
    );
    assert_eq!(
        memory.read_plain::<[u8; 9]>(PAGE_SIZE64 * 2).unwrap(),
        [4, 5, 6, 7, 8, 0x6b, 0x6b, 0x6b, 0x6b]
    );
    assert_eq!(memory.read_plain::<u8>(PAGE_SIZE64 - 4).unwrap(), 0xa5);
    assert_eq!(memory.read_plain::<u8>(PAGE_SIZE64 * 2 + 9).unwrap(), 0xa5);
}

// Test: Stream through disjoint ranges including an empty middle range.
// Expected: Range boundaries preserve data and cursors without extra bytes.
#[test]
fn multiple_range_streams_preserve_cursor_and_data() {
    use crate::ranges::GuestMemoryView;
    let memory = GuestMemory::allocate(PAGE_SIZE * 3);
    let pages = [2, 0];
    let first = PagedRange::new(1, 6, &pages[..1]).unwrap();
    let empty = PagedRange::new(0, 0, &[]).unwrap();
    let second = PagedRange::new(2, 6, &pages[1..]).unwrap();
    let ranges = || ranges::PagedRanges::new([first, empty, second]);
    check_stream_cursors(ranges().reader(&memory), ranges().writer(&memory));
    assert_eq!(
        memory.read_plain::<[u8; 6]>(PAGE_SIZE64 * 2 + 1).unwrap(),
        [1, 2, 3, 4, 5, 6]
    );
    assert_eq!(
        memory.read_plain::<[u8; 6]>(2).unwrap(),
        [7, 8, 0x6b, 0x6b, 0x6b, 0x6b]
    );
    let mut reader = ranges().reader(&memory);
    reader.skip(7).unwrap();
    assert_eq!(reader.into_inner().len(), 5);
    assert_eq!(ranges().writer(&memory).into_inner().len(), 12);
}

fn check_stream_memory_errors(mut reader: impl MemoryRead, mut writer: impl MemoryWrite) {
    assert!(matches!(
        reader.read(&mut [0; 1]),
        Err(AccessError::Memory(_))
    ));
    assert_eq!(reader.len(), 4);
    assert!(matches!(writer.write(&[1]), Err(AccessError::Memory(_))));
    assert_eq!(writer.len(), 4);
    assert!(matches!(writer.fill(1, 1), Err(AccessError::Memory(_))));
    assert_eq!(writer.len(), 4);
}

// Test: Stream from and to an inaccessible guest range through both adapters.
// Expected: Errors retain memory classification without consuming bytes.
#[test]
fn range_stream_memory_errors_preserve_cursor() {
    use crate::ranges::GuestMemoryView;
    let memory = GuestMemory::empty();
    let range = PagedRange::new(0, 4, &[0]).unwrap();
    check_stream_memory_errors(range.reader(&memory), range.writer(&memory));
    check_stream_memory_errors(
        ranges::PagedRanges::new([range]).reader(&memory),
        ranges::PagedRanges::new([range]).writer(&memory),
    );
}

struct FallbackMemory(Mutex<Vec<u8>>);

impl FallbackMemory {
    fn new() -> Self {
        Self(Mutex::new(vec![0xa5; PAGE_SIZE * 2]))
    }
}

// SAFETY: No raw mapping escapes; the mutex serializes access to owned storage.
unsafe impl GuestMemoryAccess for FallbackMemory {
    fn mapping(&self) -> Option<NonNull<u8>> {
        None
    }

    fn max_address(&self) -> u64 {
        (PAGE_SIZE * 2) as u64
    }

    unsafe fn read_fallback(
        &self,
        address: u64,
        dest: *mut u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        let bytes = self.0.lock();
        let src = &bytes[address as usize..address as usize + len];
        // SAFETY: src is bounded by locked Vec; caller passes valid dest.
        unsafe { trycopy::try_copy(src.as_ptr(), dest, len) }
            .map_err(|e| GuestMemoryBackingError::other(address, e))
    }

    unsafe fn write_fallback(
        &self,
        address: u64,
        source: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        let mut bytes = self.0.lock();
        let dst = &mut bytes[address as usize..address as usize + len];
        // SAFETY: dst is bounded by locked Vec; caller passes valid source.
        unsafe { trycopy::try_copy(source, dst.as_mut_ptr(), len) }
            .map_err(|e| GuestMemoryBackingError::other(address, e))
    }

    fn fill_fallback(
        &self,
        address: u64,
        value: u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        self.0.lock()[address as usize..address as usize + len].fill(value);
        Ok(())
    }

    fn compare_exchange_fallback(
        &self,
        address: u64,
        current: &mut [u8],
        new: &[u8],
    ) -> Result<bool, GuestMemoryBackingError> {
        let mut bytes = self.0.lock();
        let dst = &mut bytes[address as usize..address as usize + new.len()];
        if dst == current {
            dst.copy_from_slice(new);
            Ok(true)
        } else {
            current.copy_from_slice(dst);
            Ok(false)
        }
    }

    fn base_iova(&self) -> Option<u64> {
        Some(0x100000)
    }
}

fn check_fallback_access(memory: &GuestMemory, address: u64) {
    memory.write_at(address, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    memory.fill_at(address + 1, 0x7b, 2).unwrap();
    assert_eq!(
        memory.read_plain::<[u8; 4]>(address).unwrap(),
        [1, 0x7b, 0x7b, 4]
    );
    memory.write_plain(address + 4, &0x44332211u32).unwrap();
    assert_eq!(
        memory.compare_exchange(address + 4, 0u32, 99).unwrap(),
        Err(0x44332211)
    );
    assert_eq!(memory.read_plain::<u32>(address + 4).unwrap(), 0x44332211);
    assert_eq!(
        memory
            .compare_exchange(address + 4, 0x44332211u32, 0x88776655)
            .unwrap(),
        Ok(0x88776655)
    );
    assert_eq!(memory.read_plain::<u32>(address + 4).unwrap(), 0x88776655);
    assert_eq!(memory.read_plain::<u8>(address - 1).unwrap(), 0xa5);
    assert_eq!(memory.read_plain::<u8>(address + 8).unwrap(), 0xa5);
}

// Test: Perform data and atomic ops on an unmapped backing and nested view.
// Expected: Fallback preserves values, offsets, guards, and IOVA translation.
#[test]
fn fallback_access_survives_nested_views() {
    let memory = GuestMemory::new("fallback", Arc::new(FallbackMemory::new()));
    assert!(memory.full_mapping().is_none());
    assert_eq!(
        (memory.iova(8), memory.iova(PAGE_SIZE64 * 2)),
        (Some(0x100008), None)
    );
    check_fallback_access(&memory, 8);
    let view = memory
        .subrange(PAGE_SIZE64 - 4, PAGE_SIZE64, false)
        .unwrap();
    let nested = view.subrange(4, PAGE_SIZE64 - 4, false).unwrap();
    assert_eq!(nested.iova(8), Some(0x100008 + PAGE_SIZE64));
    check_fallback_access(&nested, 8);
    assert_eq!(
        memory.read_plain::<u32>(PAGE_SIZE64 + 12).unwrap(),
        0x88776655
    );
}

// Test: Access the second of two independent unmapped guest-memory regions.
// Expected: Fallback operations target that region without touching the first.
#[test]
fn multi_region_fallback_access_is_isolated() {
    let first = Arc::new(FallbackMemory::new());
    let second = Arc::new(FallbackMemory::new());
    let memory = GuestMemory::new_multi_region(
        "fallback-regions",
        PAGE_SIZE64 * 4,
        vec![Some(first.clone()), Some(second)],
    )
    .unwrap();
    check_fallback_access(&memory, PAGE_SIZE64 * 4 + 8);
    let view = memory
        .subrange(PAGE_SIZE64 * 4, PAGE_SIZE64, false)
        .unwrap();
    check_fallback_access(&view, 32);
    assert_eq!(view.iova(32), Some(0x100020));
    assert!(first.0.lock().iter().all(|&b| b == 0xa5));
    assert_eq!(
        memory.read_plain::<u8>(PAGE_SIZE64 * 3).unwrap_err().kind(),
        GuestMemoryErrorKind::OutOfRange
    );
}

#[derive(Default)]
struct LockedSegments<'a>(Vec<&'a [AtomicU8]>);

// SAFETY: LockedSegments only stores the pushed slices inside itself and never
// leaks them beyond the lifetime of the owning `LockedRangeImpl`.
unsafe impl<'a> LockedRange<'a> for LockedSegments<'a> {
    fn push_sub_range(&mut self, segment: &'a [AtomicU8]) {
        self.0.push(segment);
    }
}

fn fill_locked_range(memory: &GuestMemory, backing: &RecordingLockMapping, pages: &[u64]) {
    let range = PagedRange::new(PAGE_SIZE - 2, PAGE_SIZE + 4, pages).unwrap();
    let mut locked = memory
        .lock_range(AccessType::Write, range, LockedSegments::default())
        .unwrap();
    assert_eq!(
        backing.take_operations(),
        [LockOperation::Lock(pages.to_vec())]
    );
    let actual: Vec<_> = locked
        .get()
        .0
        .iter()
        .flat_map(|s| s.iter())
        .map(|b| b.load(Ordering::Relaxed))
        .collect();
    assert_eq!(actual, vec![0xa5; PAGE_SIZE + 4]);
    for byte in locked.get_mut().0.iter().flat_map(|s| s.iter()) {
        byte.store(0x6b, Ordering::Relaxed);
    }
}

// Test: Lock a partial scattered range and write through its exposed segments.
// Expected: Data follows page order and drop unlocks the exact locked pages.
#[test]
fn locked_range_exposes_selected_bytes_and_releases_pages() {
    let backing = Arc::new(RecordingLockMapping::new(PAGE_SIZE * 4));
    let memory = GuestMemory::new("locked-range", backing.clone());
    memory.fill_at(0, 0xa5, PAGE_SIZE * 4).unwrap();
    let pages = [2, 0, 1];
    fill_locked_range(&memory, &backing, &pages);
    assert_eq!(
        backing.take_operations(),
        [LockOperation::Unlock(pages.to_vec())]
    );
    let mut actual = vec![0; PAGE_SIZE * 4];
    memory.read_at(0, &mut actual).unwrap();
    let mut expected = vec![0xa5; PAGE_SIZE * 4];
    expected[..PAGE_SIZE + 2].fill(0x6b);
    expected[PAGE_SIZE * 3 - 2..PAGE_SIZE * 3].fill(0x6b);
    assert_eq!(actual, expected);
}

// Test: Probe mapped, absent, out-of-bounds, and overflowing guest addresses.
// Expected: Invalid probes fail without modifying mapped guest data.
#[test]
fn probes_validate_access_without_changing_data() {
    let memory = GuestMemory::new("probe", create_sparse_mapping());
    memory.fill_at(0, 0x7b, PAGE_SIZE).unwrap();
    memory.probe_gpns(&[0, 512, 1023]).unwrap();
    memory.probe_gpns(&[]).unwrap();
    memory.probe_gpa_readable(0).unwrap();
    memory.probe_gpa_writable(0).unwrap();
    for gpn in [256, 1024, u64::MAX] {
        assert!(memory.probe_gpns(&[gpn]).is_err());
    }
    for address in [SIZE_1MB as u64, SIZE_1MB as u64 * 4, u64::MAX] {
        assert!(memory.probe_gpa_readable(address).is_err());
        assert!(memory.probe_gpa_writable(address).is_err());
    }
    let mut actual = vec![0; PAGE_SIZE];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, vec![0x7b; PAGE_SIZE]);
}

fn assert_lock_ops(backing: &RecordingLockMapping, expected: &[LockOperation]) {
    assert_eq!(backing.take_operations(), expected);
}

fn seeded_lock_memory() -> (Arc<RecordingLockMapping>, GuestMemory) {
    let backing = Arc::new(RecordingLockMapping::new(PAGE_SIZE * 3));
    let memory = GuestMemory::new("page-handles", backing.clone());
    for (idx, val) in [(0, 0x1a), (1, 0x2a), (2, 0x3a)] {
        memory.fill_at(PAGE_SIZE64 * idx, val, PAGE_SIZE).unwrap();
    }
    (backing, memory)
}

// Test: Lock repeated reordered pages and retain handles after dropping view.
// Expected: Handles keep data, repeated pages alias, and drops unlock all.
#[test]
fn locked_page_handles_preserve_order_aliases_and_lifetime() {
    let (backing, memory) = seeded_lock_memory();
    let kernel = memory
        .lock_kernel_gpns(AccessType::Write, &[2, 0, 2])
        .unwrap();
    let user = memory.lock_user_gpns(AccessType::Read, &[1]).unwrap();
    assert_lock_ops(
        &backing,
        &[
            LockOperation::Lock(vec![2, 0, 2]),
            LockOperation::Lock(vec![1]),
        ],
    );
    drop(memory);
    let pages = kernel.pages();
    assert_eq!(pages.len(), 3);
    assert_eq!(pages[0][0].load(Ordering::Relaxed), 0x3a);
    assert_eq!(pages[1][0].load(Ordering::Relaxed), 0x1a);
    pages[0][0].store(0x6b, Ordering::Relaxed);
    assert_eq!(pages[2][0].load(Ordering::Relaxed), 0x6b);
    assert_eq!(user.pages()[0][0].load(Ordering::Relaxed), 0x2a);
    drop((kernel, user));
    assert_lock_ops(
        &backing,
        &[
            LockOperation::Unlock(vec![2, 0, 2]),
            LockOperation::Unlock(vec![1]),
        ],
    );
}

// Test: Allocate a non-page-sized heap and edit via byte and atomic APIs.
// Expected: Size rounds up, starts zeroed, and both views share storage.
#[test]
fn heap_memory_byte_and_atomic_views_share_aligned_storage() {
    let mut heap = AlignedHeapMemory::new(PAGE_SIZE + 1);
    assert_eq!(heap.len(), PAGE_SIZE * 2);
    assert!(heap.as_bytes().iter().all(|&b| b == 0));
    heap.as_mut_bytes()[PAGE_SIZE] = 0x6b;
    let atomic: &mut [AtomicU8] = heap.as_mut();
    atomic[0].store(0x5a, Ordering::Relaxed);
    heap[1] = AtomicU8::new(0x7c);
    let atomic: &[AtomicU8] = heap.as_ref();
    assert_eq!(atomic[PAGE_SIZE].load(Ordering::Relaxed), 0x6b);
    let memory = GuestMemory::new("heap-views", heap);
    let (ptr, len) = memory.full_mapping().unwrap();
    assert_eq!((ptr as usize % PAGE_SIZE, len), (0, PAGE_SIZE * 2));
    assert_eq!(memory.read_plain::<[u8; 2]>(0).unwrap(), [0x5a, 0x7c]);
    assert_eq!(memory.read_plain::<u8>(PAGE_SIZE64).unwrap(), 0x6b);
}

// Test: Read and write the same shared allocation through guest and host.
// Expected: Both views see each other's writes and report the full mapping.
#[test]
fn shared_allocation_observes_bidirectional_writes() {
    let shared = Arc::new(sparse_mmap::alloc::SharedMem::new(
        sparse_mmap::alloc::Allocation::new(PAGE_SIZE).unwrap(),
    ));
    shared[0].store(0x5a, Ordering::Relaxed);
    let memory = GuestMemory::new("shared-allocation", shared.clone());
    assert_eq!(memory.full_mapping().unwrap().1, PAGE_SIZE);
    assert_eq!(memory.read_plain::<u8>(0).unwrap(), 0x5a);
    memory.write_plain(1, &0x6bu8).unwrap();
    assert_eq!(shared[1].load(Ordering::Relaxed), 0x6b);
}

// Test: Nest aligned views across permitted and denied bitmap pages.
// Expected: Views keep page permissions and do not expose bypassing mappings.
#[cfg(feature = "bitmap")]
#[test]
fn bitmap_permissions_survive_aligned_nested_views() {
    let mapping = SparseMapping::new(PAGE_SIZE * 4).unwrap();
    mapping.alloc(0, PAGE_SIZE * 4).unwrap();
    let memory = GuestMemory::new(
        "bitmap-views",
        TestMapping {
            mapping,
            bitmap: Some(vec![0b0101]),
        },
    );
    assert!(memory.full_mapping().is_none());
    let view = memory
        .subrange(PAGE_SIZE64, PAGE_SIZE64 * 2, false)
        .unwrap();
    assert!(view.full_mapping().is_none());
    for address in [0, PAGE_SIZE64 - 1] {
        assert!(memory.read_plain::<u8>(PAGE_SIZE64 + address).is_err());
        assert!(view.read_plain::<u8>(address).is_err());
        assert!(view.write_plain(address, &0x5au8).is_err());
    }
    view.write_plain(PAGE_SIZE64, &0x6bu8).unwrap();
    assert_eq!(memory.read_plain::<u8>(PAGE_SIZE64 * 2).unwrap(), 0x6b);
    let nested = view.subrange(PAGE_SIZE64, PAGE_SIZE64, false).unwrap();
    nested.fill_at(0, 0x7c, PAGE_SIZE).unwrap();
    let mut actual = vec![0; PAGE_SIZE];
    memory.read_at(PAGE_SIZE64 * 2, &mut actual).unwrap();
    assert_eq!(actual, vec![0x7c; PAGE_SIZE]);
    assert!(nested.read_plain::<u8>(PAGE_SIZE64).is_err());
}

// IGNORED: A known product bug drops the byte offset in unaligned bitmap views.
//       Keep this regression ignored until a separate production fix.
//
// Test: Access a denied parent page through an unaligned bitmap-backed view.
// Expected: The view rejects the same byte as its parent (known product bug).
#[cfg(feature = "bitmap")]
#[test]
#[ignore = "known product bug: unaligned subrange bitmap checks lose the byte offset"]
fn known_bug_unaligned_bitmap_view_must_not_allow_denied_parent_byte() {
    let mapping = SparseMapping::new(PAGE_SIZE * 4).unwrap();
    mapping.alloc(0, PAGE_SIZE * 4).unwrap();
    let memory = GuestMemory::new(
        "bitmap-unaligned",
        TestMapping {
            mapping,
            bitmap: Some(vec![0b0101]),
        },
    );
    assert!(memory.read_plain::<u8>(PAGE_SIZE64 * 3).is_err());
    let view = memory
        .subrange(PAGE_SIZE64 + 1, PAGE_SIZE64 * 2, false)
        .unwrap();
    assert!(view.read_plain::<u8>(PAGE_SIZE64 * 2 - 1).is_err());
}
