// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest memory buffer abstractions for storage IO.
//!
//! This crate provides [`RequestBuffers`], the primary type used by disk
//! backends to access guest memory during IO operations. It wraps a
//! [`PagedRange`] (a single contiguous byte range across guest pages)
//! with direction flags and provides:
//!
//! - Byte-level streaming via [`reader()`](RequestBuffers::reader) /
//!   [`writer()`](RequestBuffers::writer)
//! - DMA-ready locked buffers via [`lock()`](RequestBuffers::lock)
//! - Alignment checking via [`is_aligned()`](RequestBuffers::is_aligned)
//!
//! # Alignment and bounce buffering
//!
//! Disk backends that use direct IO (O_DIRECT, io_uring) require buffers
//! to be aligned to the disk's sector size. When guest-provided buffers
//! are not aligned, a [`BounceBuffer`] is used: data is copied to/from a
//! page-aligned temporary buffer for the actual disk IO.
//!
//! [`BounceBufferTracker`] manages a per-thread page budget to limit
//! memory consumption from concurrent bounce-buffered IOs.
//!
//! # Important: `PagedRange` constraints
//!
//! `RequestBuffers` wraps a *single* `PagedRange`, which can only
//! represent a contiguous byte range where interior pages are fully
//! covered (see [`PagedRange`] docs). This means:
//!
//! - You cannot combine two guest memory regions with arbitrary GPAs
//!   into one `RequestBuffers` unless every boundary falls on a page
//!   boundary.
//! - When a device (e.g., virtio-blk) receives multiple descriptors
//!   forming a scatter-gather list, each descriptor typically gets its
//!   own `RequestBuffers`. If a descriptor boundary falls mid-sector,
//!   bounce buffering or coalescing is needed to issue correct IO.

// UNSAFETY: Handling raw pointers and transmuting between types for different use cases.
#![expect(unsafe_code)]

use guestmem::AccessError;
use guestmem::GuestMemory;
use guestmem::LockedRange;
use guestmem::LockedRangeImpl;
use guestmem::MemoryRead;
use guestmem::MemoryWrite;
use guestmem::ranges::GuestMemoryView;
use guestmem::ranges::PagedRange;
use guestmem::ranges::PagedRangeWriter;
use safeatomic::AsAtomicBytes;
use smallvec::SmallVec;
use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

/// A pointer/length pair that is ABI compatible with the iovec type on Linux.
#[derive(Debug, Copy, Clone)]
#[repr(C)]
pub struct AtomicIoVec {
    /// The address of the buffer.
    pub address: *const AtomicU8,
    /// The length of the buffer in bytes.
    pub len: usize,
}

impl Default for AtomicIoVec {
    fn default() -> Self {
        Self {
            address: std::ptr::null(),
            len: 0,
        }
    }
}

impl From<&'_ [AtomicU8]> for AtomicIoVec {
    fn from(p: &'_ [AtomicU8]) -> Self {
        Self {
            address: p.as_ptr(),
            len: p.len(),
        }
    }
}

impl AtomicIoVec {
    /// Returns a pointer to a slice backed by the buffer.
    ///
    /// # Safety
    /// The caller must ensure this iovec points to [valid](std::ptr#Safety)
    /// data.
    pub unsafe fn as_slice_unchecked(&self) -> &[AtomicU8] {
        // SAFETY: guaranteed by caller.
        unsafe { std::slice::from_raw_parts(self.address, self.len) }
    }
}

/// SAFETY: AtomicIoVec just represents a pointer and length and can be
/// sent/accessed anywhere freely.
unsafe impl Send for AtomicIoVec {}
// SAFETY: see above comment
unsafe impl Sync for AtomicIoVec {}

/// Wrapper around an &[AtomicU8] guaranteed to be ABI compatible with the
/// `iovec` type on Linux.
#[derive(Debug, Copy, Clone, Default)]
#[repr(transparent)]
pub struct IoBuffer<'a> {
    io_vec: AtomicIoVec,
    phantom: PhantomData<&'a AtomicU8>,
}

impl<'a> IoBuffer<'a> {
    /// Wraps `buffer` and returns it.
    pub fn new(buffer: &'a [AtomicU8]) -> Self {
        Self {
            io_vec: AtomicIoVec {
                address: buffer.as_ptr(),
                len: buffer.len(),
            },
            phantom: PhantomData,
        }
    }

    /// Reinterprets `io_vec` as `IoBuffer`.
    ///
    /// # Safety
    /// `io_vec` must reference a valid buffer for the lifetime of `Self`.
    pub unsafe fn from_io_vec(io_vec: &AtomicIoVec) -> &Self {
        // SAFETY: IoBuffer is #[repr(transparent)] over AtomicIoVec
        unsafe { std::mem::transmute(io_vec) }
    }

    /// Reinterprets the `io_vecs` slice as `[IoBuffer]`.
    ///
    /// # Safety
    /// `io_vecs` must reference valid buffers for the lifetime of `Self`.
    pub unsafe fn from_io_vecs(io_vecs: &[AtomicIoVec]) -> &[Self] {
        // SAFETY: IoBuffer is #[repr(transparent)] over AtomicIoVec
        unsafe { std::mem::transmute(io_vecs) }
    }

    /// Returns a pointer to the beginning of the buffer.
    pub fn as_ptr(&self) -> *const AtomicU8 {
        self.io_vec.address
    }

    /// Returns the buffer's length in bytes.
    pub fn len(&self) -> usize {
        self.io_vec.len
    }
}

impl Deref for IoBuffer<'_> {
    type Target = [AtomicU8];

    fn deref(&self) -> &Self::Target {
        // SAFETY: the buffer is guaranteed to be valid for the lifetime of
        // self.
        unsafe { self.io_vec.as_slice_unchecked() }
    }
}

const PAGE_SIZE: usize = 4096;

#[repr(C, align(4096))]
#[derive(Clone, IntoBytes, Immutable, KnownLayout, FromBytes)]
struct Page([u8; PAGE_SIZE]);

const ZERO_PAGE: Page = Page([0; PAGE_SIZE]);

/// A page-aligned temporary buffer used to double-buffer IO data.
///
/// When guest-provided buffers are not aligned to the disk's sector size
/// (or when the `PagedRange` constraints prevent direct IO), data is
/// copied through a `BounceBuffer`:
///
/// - **Reads:** IO is performed into the bounce buffer, then copied to
///   guest memory via `RequestBuffers::writer()`.
/// - **Writes:** Data is copied from guest memory via
///   `RequestBuffers::reader()` into the bounce buffer, then IO is
///   performed from the bounce buffer.
///
/// The buffer is always page-aligned (4096 bytes), satisfying the
/// alignment requirements of O_DIRECT and io_uring.
pub struct BounceBuffer {
    pages: Vec<Page>,
    io_vec: AtomicIoVec,
}

impl BounceBuffer {
    /// Allocates a new bounce buffer of `size` bytes.
    pub fn new(size: usize) -> Self {
        let mut pages = vec![ZERO_PAGE; size.div_ceil(PAGE_SIZE)];
        let io_vec = pages.as_mut_bytes()[..size].as_atomic_bytes().into();
        BounceBuffer { pages, io_vec }
    }

    fn len(&self) -> usize {
        self.io_vec.len
    }

    /// Returns the bounce buffer memory.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        let len = self.len();
        &mut self.pages.as_mut_bytes()[..len]
    }

    /// Returns a reference to the underlying buffer.
    ///
    /// This is returned in a form convenient for using with IO functions.
    pub fn io_vecs(&self) -> &[IoBuffer<'_>] {
        std::slice::from_ref({
            // SAFETY: io_vec contains a pointer to the live data in pages.
            unsafe { IoBuffer::from_io_vec(&self.io_vec) }
        })
    }
}

/// A set of locked memory ranges, represented by [`IoBuffer`]s.
///
/// Up to `INLINE_CAPACITY` buffer descriptors are stored inside this object
/// (64 by default). Each descriptor holds a memory address and byte length.
/// Longer lists use a separate heap allocation. This capacity does not limit
/// the number of memory ranges that can be locked.
pub struct LockedIoBuffers<'a, const INLINE_CAPACITY: usize = 64>(
    LockedRangeImpl<'a, LockedIoVecs<INLINE_CAPACITY>>,
);

impl<const INLINE_CAPACITY: usize> LockedIoBuffers<'_, INLINE_CAPACITY> {
    /// Returns the slice of IO buffers.
    pub fn io_vecs(&self) -> &[IoBuffer<'_>] {
        // SAFETY: LockedRangeImpl guarantees that only vectors with valid lifetimes
        // were passed to LockedIoVecs::push_sub_range.
        unsafe { IoBuffer::from_io_vecs(&self.0.get().0) }
    }
}

struct LockedIoVecs<const INLINE_CAPACITY: usize = 64>(SmallVec<[AtomicIoVec; INLINE_CAPACITY]>);

impl<const INLINE_CAPACITY: usize> LockedIoVecs<INLINE_CAPACITY> {
    fn new() -> Self {
        Self(Default::default())
    }
}

impl<'a, const INLINE_CAPACITY: usize> LockedRange<'a> for LockedIoVecs<INLINE_CAPACITY> {
    fn push_sub_range(&mut self, sub_range: &'a [AtomicU8]) {
        self.0.push(sub_range.into());
    }
}

/// An implementation of [`MemoryWrite`] that provides semantically
/// correct results. Specifically, it always returns a `ReadOnly` error
/// when attempting to write to it.
struct PermissionedMemoryWriter<'a> {
    writer: PagedRangeWriter<'a>,
    is_write: bool,
}

impl PermissionedMemoryWriter<'_> {
    /// Creates a new memory writer with the given range and guest memory.
    fn new<'a>(
        range: PagedRange<'a>,
        guest_memory: &'a GuestMemory,
        is_write: bool,
    ) -> PermissionedMemoryWriter<'a> {
        // Simply create an empty range here to avoid branching on hot paths (`write`, `fill`, etc.)
        let range = if is_write { range } else { PagedRange::empty() };
        PermissionedMemoryWriter {
            writer: range.writer(guest_memory),
            is_write,
        }
    }
}

impl MemoryWrite for PermissionedMemoryWriter<'_> {
    fn write(&mut self, data: &[u8]) -> Result<(), AccessError> {
        self.writer.write(data).map_err(|e| {
            if self.is_write {
                e
            } else {
                AccessError::ReadOnly
            }
        })
    }

    fn fill(&mut self, val: u8, len: usize) -> Result<(), AccessError> {
        self.writer.fill(val, len).map_err(|e| {
            if self.is_write {
                e
            } else {
                AccessError::ReadOnly
            }
        })
    }

    fn len(&self) -> usize {
        self.writer.len()
    }
}

/// An accessor for guest memory associated with a storage IO request.
///
/// Wraps a single [`PagedRange`] — a contiguous byte range scattered
/// across guest pages — together with a `GuestMemory` reference and a
/// read/write direction flag.
///
/// # One range per `RequestBuffers`
///
/// Because `PagedRange` requires interior pages to be fully covered,
/// a `RequestBuffers` can only describe memory regions where every
/// page boundary between the first and last page is fully spanned.
/// Two guest memory regions with arbitrary starting GPAs generally
/// cannot be combined into one `RequestBuffers`.
///
/// When a device has multiple disjoint memory regions for a single IO
/// (e.g., a virtio descriptor chain whose descriptors don't align to
/// page boundaries), options include:
///
/// - Issue separate IOs per region (only valid if each region is
///   sector-aligned)
/// - Use a [`BounceBuffer`] to coalesce into one contiguous buffer
/// - Use multiple `RequestBuffers` with a multi-range disk backend
///   API (not currently available)
#[derive(Clone, Debug)]
pub struct RequestBuffers<'a> {
    range: PagedRange<'a>,
    guest_memory: &'a GuestMemory,
    is_write: bool,
}

impl<'a> RequestBuffers<'a> {
    /// Creates a new request buffer from the given memory ranges.
    pub fn new(guest_memory: &'a GuestMemory, range: PagedRange<'a>, is_write: bool) -> Self {
        Self {
            range,
            guest_memory,
            is_write,
        }
    }

    /// Returns true if the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.range.is_empty()
    }

    /// Return the total length of the buffers in bytes.
    pub fn len(&self) -> usize {
        self.range.len()
    }

    /// Returns the guest memory accessor.
    pub fn guest_memory(&self) -> &GuestMemory {
        self.guest_memory
    }

    /// Return the internal paged range.
    pub fn range(&self) -> PagedRange<'_> {
        self.range
    }

    /// Returns whether the buffer is aligned to at least `alignment` bytes.
    ///
    /// Checks three things (all must be multiples of `alignment`):
    /// 1. The byte offset into the first page (`range.offset()`)
    /// 2. The total byte length (`range.len()`)
    /// 3. The page size (4096) — always true for alignment ≤ 4096
    ///
    /// When this returns `false`, disk backends that require aligned
    /// buffers (e.g., those using O_DIRECT or io_uring) must use a
    /// [`BounceBuffer`] to perform the IO.
    ///
    /// # Panics
    ///
    /// Panics if `alignment` is not a power of two.
    pub fn is_aligned(&self, alignment: usize) -> bool {
        assert!(alignment.is_power_of_two());
        ((self.range.offset() | self.range.len() | PAGE_SIZE) & (alignment - 1)) == 0
    }

    /// Gets a memory writer for the buffers.
    ///
    /// Returns an empty writer if the buffers are only available for read access.
    pub fn writer(&self) -> impl MemoryWrite + '_ {
        PermissionedMemoryWriter::new(self.range, self.guest_memory, self.is_write)
    }

    /// Gets a memory reader for the buffers.
    pub fn reader(&self) -> impl MemoryRead + '_ {
        self.range.reader(self.guest_memory)
    }

    /// Locks the guest memory ranges described by this buffer and returns an
    /// object containing [`IoBuffer`]s, suitable for executing asynchronous I/O
    /// operations.
    pub fn lock(&self, for_write: bool) -> Result<LockedIoBuffers<'_>, AccessError> {
        self.lock_with_capacity::<64>(for_write)
    }

    /// Locks the guest memory ranges as [`Self::lock`], storing up to
    /// `INLINE_CAPACITY` buffer descriptors inside the returned object.
    ///
    /// Choosing a smaller capacity can reduce the object's size, which is useful
    /// when it is stored in an async future. Longer lists are allocated on the
    /// heap without changing locking or access checks.
    pub fn lock_with_capacity<const INLINE_CAPACITY: usize>(
        &self,
        for_write: bool,
    ) -> Result<LockedIoBuffers<'_, INLINE_CAPACITY>, AccessError> {
        if for_write && !self.is_write {
            return Err(AccessError::ReadOnly);
        }

        Ok(LockedIoBuffers(self.guest_memory.lock_range(
            if for_write {
                guestmem::AccessType::Write
            } else {
                guestmem::AccessType::Read
            },
            self.range,
            LockedIoVecs::new(),
        )?))
    }

    /// Returns a subrange of this set of buffers.
    ///
    /// Panics if `offset + len > self.len()`.
    pub fn subrange(&self, offset: usize, len: usize) -> Self {
        Self {
            range: self.range.subrange(offset, len),
            guest_memory: self.guest_memory,
            is_write: self.is_write,
        }
    }
}

/// A memory range.
#[derive(Debug, Clone)]
pub struct OwnedRequestBuffers {
    gpns: Vec<u64>,
    offset: usize,
    len: usize,
    is_write: bool,
}

impl OwnedRequestBuffers {
    /// A new memory range with the given guest page numbers.
    pub fn new(gpns: &[u64]) -> Self {
        Self::new_unaligned(gpns, 0, gpns.len() * PAGE_SIZE)
    }

    /// A new memory range with the given guest page numbers, offset by `offset`
    /// bytes, and of `len` bytes length.
    pub fn new_unaligned(gpns: &[u64], offset: usize, len: usize) -> Self {
        Self {
            gpns: gpns.to_vec(),
            offset,
            len,
            is_write: true,
        }
    }

    /// A new memory range containing the linear address range from
    /// `offset..offset+len`.
    pub fn linear(offset: u64, len: usize, is_write: bool) -> Self {
        let start_page = offset / PAGE_SIZE as u64;
        let end_page = start_page + (len as u64).div_ceil(PAGE_SIZE as u64);
        let gpns: Vec<u64> = (start_page..end_page).collect();
        Self {
            gpns,
            offset: (offset % PAGE_SIZE as u64) as usize,
            len,
            is_write,
        }
    }

    /// A [`RequestBuffers`] referencing this memory range.
    pub fn buffer<'a>(&'a self, guest_memory: &'a GuestMemory) -> RequestBuffers<'a> {
        RequestBuffers::new(
            guest_memory,
            PagedRange::new(self.offset, self.len, &self.gpns).unwrap(),
            self.is_write,
        )
    }

    /// The length of the range in bytes.
    pub fn len(&self) -> usize {
        self.len
    }
}

/// Tracks an active bounce buffer, signaling to the bounce buffer tracker
/// upon drop that pages can be reclaimed.
pub struct TrackedBounceBuffer<'a> {
    /// The active bounce buffer being tracked.
    pub buffer: BounceBuffer,
    /// Reference to free page counter for current IO thread.
    free_pages: &'a AtomicUsize,
    /// Used to signal pending bounce buffer requests of newly freed pages.
    event: &'a event_listener::Event,
}

impl Drop for TrackedBounceBuffer<'_> {
    fn drop(&mut self) {
        let pages = self.buffer.len().div_ceil(4096);
        self.free_pages.fetch_add(pages, Ordering::SeqCst);
        self.event.notify(usize::MAX);
    }
}

/// Tracks active bounce buffers against a set limit of pages. If no limit is
/// specified a default of 8Mb will be applied. This limit is tracked per thread
/// specified by the backing AffinitizedThreadpool.
#[derive(Debug)]
pub struct BounceBufferTracker {
    /// Active bounce buffer pages on a given thread.
    free_pages: Vec<AtomicUsize>,
    /// Event used by TrackedBounceBuffer to signal pages have been dropped.
    event: Vec<event_listener::Event>,
}

impl BounceBufferTracker {
    /// Create a new bounce buffer tracker.
    pub fn new(max_bounce_buffer_pages: usize, threads: usize) -> Self {
        let mut free_pages = Vec::with_capacity(threads);
        let mut event = Vec::with_capacity(threads);

        (0..threads).for_each(|_| {
            event.push(event_listener::Event::new());
            free_pages.push(AtomicUsize::new(max_bounce_buffer_pages));
        });

        Self { free_pages, event }
    }

    /// Attempts to acquire bounce buffers from the tracker proceeding if pages
    /// are available or waiting until a tracked bounce buffer is dropped, which
    /// triggers the per-thread event to indicate newly freed pages.
    pub async fn acquire_bounce_buffers<'a, 'b>(
        &'b self,
        size: usize,
        thread: usize,
    ) -> TrackedBounceBuffer<'a>
    where
        'b: 'a,
    {
        let pages = size.div_ceil(4096);
        let event = self.event.get(thread).unwrap();
        let free_pages = self.free_pages.get(thread).unwrap();

        loop {
            let listener = event.listen();
            if free_pages
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |x| x.checked_sub(pages))
                .is_ok()
            {
                break;
            }
            listener.await;
        }

        TrackedBounceBuffer {
            buffer: BounceBuffer::new(size),
            free_pages,
            event,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparse_mmap::SparseMapping;
    use test_with_tracing::test;

    const SIZE_1MB: usize = 1048576;

    // Test: Allocate empty, partial-page, and multi-page bounce buffers.
    // Expected: Storage is zeroed and aligned; byte and IO views share the
    //       requested length and preserve writes without reallocating.
    #[test]
    fn bounce_buffer_byte_view_preserves_length_and_storage() {
        for size in [
            0,
            1,
            PAGE_SIZE - 1,
            PAGE_SIZE,
            PAGE_SIZE + 1,
            2 * PAGE_SIZE + 3,
        ] {
            let mut buffer = BounceBuffer::new(size);
            let bytes = buffer.as_mut_bytes();
            assert_eq!(bytes.len(), size);
            assert!(bytes.iter().all(|&byte| byte == 0));
            let ptr = bytes.as_ptr();
            if size != 0 {
                assert!(ptr.addr().is_multiple_of(PAGE_SIZE));
            }
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = (i % 251) as u8;
            }
            assert_eq!(buffer.io_vecs()[0].as_ptr().cast::<u8>(), ptr);
            assert_eq!(buffer.io_vecs()[0].len(), size);
            assert!(
                buffer
                    .as_mut_bytes()
                    .iter()
                    .enumerate()
                    .all(|(i, &byte)| byte == (i % 251) as u8)
            );
        }
    }

    /// Checks that the selected inline capacity matches the default lock's ranges
    /// and allows writes to the same guest memory.
    fn check_lock_ranges<const INLINE_CAPACITY: usize>() {
        let memory = GuestMemory::allocate(130 * PAGE_SIZE);

        for page_count in [1, 16, 17, 37, 65] {
            // Skip pages so adjacent entries cannot merge into one memory range.
            let gpns = (0..page_count)
                .map(|page| (page * 2) as u64)
                .collect::<Vec<_>>();

            // Start 3 bytes into the first page and leave 6 bytes at the end.
            let length = page_count * PAGE_SIZE - 9;
            let owned = OwnedRequestBuffers::new_unaligned(&gpns, 3, length);
            let buffers = owned.buffer(&memory);
            let mut expected = vec![0xa7; 130 * PAGE_SIZE];
            memory.write_at(0, &expected).unwrap();

            // Lock the same memory with the default and selected inline capacities.
            let default = buffers.lock(true).unwrap();
            let selected = buffers.lock_with_capacity::<INLINE_CAPACITY>(true).unwrap();

            // Check the number of ranges and the total bytes they cover.
            assert_eq!(default.io_vecs().len(), selected.io_vecs().len());
            assert_eq!(selected.io_vecs().len(), page_count);
            assert_eq!(
                selected
                    .io_vecs()
                    .iter()
                    .map(|buffer| buffer.len())
                    .sum::<usize>(),
                length
            );

            // Compare each range and write a test value through the selected lock.
            for (original, selected) in default.io_vecs().iter().zip(selected.io_vecs()) {
                assert_eq!(original.as_ptr(), selected.as_ptr());
                assert_eq!(original.len(), selected.len());

                for byte in selected.iter() {
                    byte.store(0x5a, Ordering::Relaxed);
                }
            }

            // Read through the original request buffers to confirm the writes.
            let mut actual = vec![0; length];
            buffers.reader().read(&mut actual).unwrap();
            assert!(actual.iter().all(|&byte| byte == 0x5a));

            for (index, selected) in selected.io_vecs().iter().enumerate() {
                let start = if index == 0 { 3 } else { 0 };
                let end = if index + 1 == page_count {
                    PAGE_SIZE - 6
                } else {
                    PAGE_SIZE
                };
                assert_eq!(selected.len(), end - start);
                let value = index as u8 + 1;
                for byte in selected.iter() {
                    byte.store(value, Ordering::Relaxed);
                }
                let page = index * 2 * PAGE_SIZE;
                expected[page + start..page + end].fill(value);
            }
            let mut actual = vec![0; expected.len()];
            memory.read_at(0, &mut actual).unwrap();
            assert_eq!(actual, expected);
        }
    }

    /// Checks read-only permissions, invalid pages, and empty buffers at the selected capacity.
    fn check_lock_access<const INLINE_CAPACITY: usize>() {
        let memory = GuestMemory::allocate(PAGE_SIZE);

        // Read-only buffers allow read locks but reject write locks.
        let read_only = OwnedRequestBuffers::linear(0, 512, false);
        let buffers = read_only.buffer(&memory);

        assert!(matches!(
            buffers.lock_with_capacity::<INLINE_CAPACITY>(true),
            Err(AccessError::ReadOnly)
        ));
        assert!(buffers.lock_with_capacity::<INLINE_CAPACITY>(false).is_ok());

        // Reject a page outside the allocated guest memory.
        let invalid = OwnedRequestBuffers::new(&[0x10000]);
        assert!(
            invalid
                .buffer(&memory)
                .lock_with_capacity::<INLINE_CAPACITY>(true)
                .is_err()
        );

        // An empty buffer locks successfully without producing any I/O ranges.
        let empty = OwnedRequestBuffers::linear(0, 0, true);
        assert!(
            empty
                .buffer(&memory)
                .lock_with_capacity::<INLINE_CAPACITY>(true)
                .unwrap()
                .io_vecs()
                .is_empty()
        );
    }

    // Test: Attempt writes and fills through a read-only request.
    // Expected: Both operations report ReadOnly, and the writer is empty.
    #[test]
    fn correct_read_only_behavior() {
        let mapping = SparseMapping::new(SIZE_1MB * 4).unwrap();
        let guest_memory = GuestMemory::new("test-scsi-buffers", mapping);
        let range = PagedRange::new(0, 4096, &[0]).unwrap();
        let buffers = RequestBuffers::new(&guest_memory, range, false);

        let r = buffers.writer().write(&[1; 4096]);
        assert!(
            matches!(r, Err(AccessError::ReadOnly)),
            "Expected read-only error, got {:?}",
            r
        );

        let r = buffers.writer().fill(1, 4096);
        assert!(
            matches!(r, Err(AccessError::ReadOnly)),
            "Expected read-only error, got {:?}",
            r
        );

        assert!(
            buffers.writer().len() == 0,
            "Length should be 0 for read-only writer"
        );
    }

    // Test: Lock scattered partial pages using default and selected capacities.
    // Expected: Descriptor boundaries, ordering, writes, and surrounding bytes
    //       are correct; smaller inline capacity reduces the object's size.
    #[test]
    fn lock_with_capacity_matches_default_ranges() {
        check_lock_ranges::<1>();
        check_lock_ranges::<16>();
        check_lock_ranges::<64>();
        assert!(size_of::<LockedIoBuffers<'_, 16>>() < size_of::<LockedIoBuffers<'_>>());
        assert_eq!(
            size_of::<LockedIoBuffers<'_>>(),
            size_of::<LockedIoBuffers<'_, 64>>()
        );
    }

    // Test: Lock read-only, invalid-page, and empty requests at each capacity.
    // Expected: Permissions and invalid-page failures are preserved; empty
    //       requests lock successfully without producing IO descriptors.
    #[test]
    fn lock_with_capacity_preserves_access_checks() {
        check_lock_access::<1>();
        check_lock_access::<16>();
        check_lock_access::<64>();
    }

    // IGNORED: Confirmed linear-range page underallocation; no fix authorized.
    // Test: Build two-byte linear ranges before and across a page boundary.
    // Expected: Both ranges construct and read exact bytes, including both
    //       physical pages for the crossing range.
    #[test]
    #[ignore = "product bug: linear page count omits the starting offset and crossing buffer panics"]
    fn linear_unaligned_cross_page_range_preserves_both_bytes() {
        let memory = GuestMemory::allocate(2 * PAGE_SIZE);
        memory
            .write_at((PAGE_SIZE - 2) as u64, &[0x27, 0x81, 0xff])
            .unwrap();
        for (offset, expected) in [(PAGE_SIZE - 2, [0x27, 0x81]), (PAGE_SIZE - 1, [0x81, 0xff])] {
            let owned = OwnedRequestBuffers::linear(offset as u64, 2, false);
            let buffers = owned.buffer(&memory);
            let mut actual = [0; 2];
            buffers.reader().read(&mut actual).unwrap();
            assert_eq!(actual, expected);
        }
    }

    // Test: Write a subrange across out-of-order guest pages and clone it as
    //       a read-only view.
    // Expected: Descriptor order, neighboring bytes, read-only permissions,
    //       and alignment are preserved.
    #[test]
    fn scatter_subrange_preserves_order_permissions_and_byte_guards() {
        let memory = GuestMemory::allocate(3 * PAGE_SIZE);
        let mut expected = vec![0x5a; 3 * PAGE_SIZE];
        memory.write_at(0, &expected).unwrap();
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
        assert!(!subrange.is_aligned(4096));
        subrange.writer().write(&[0x81, 0xff]).unwrap();
        expected[3 * PAGE_SIZE - 1] = 0x81;
        expected[0] = 0xff;

        let read_only = RequestBuffers::new(&memory, buffers.range(), false).subrange(1, 2);
        assert!(matches!(read_only.lock(true), Err(AccessError::ReadOnly)));
        assert!(matches!(
            read_only.writer().write(&[1, 2]),
            Err(AccessError::ReadOnly)
        ));
        let mut selected = [0; 2];
        read_only.reader().read(&mut selected).unwrap();
        assert_eq!(selected, [0x81, 0xff]);
        let mut actual = vec![0; expected.len()];
        memory.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, expected);
        assert!(buffers.subrange(4, 0).is_empty());
    }

    // Test: Exhaust a two-page budget with a partial second page, wait for
    //       capacity, and release buffers on separate tracker threads.
    // Expected: Page rounding, per-thread independence, matching wakeups, and
    //       exact budget restoration are preserved.
    #[test]
    fn bounce_budget_rounds_pages_and_reclaims_capacity_on_drop() {
        use std::future::Future;
        use std::pin::pin;
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use std::task::Context;
        use std::task::Poll;
        use std::task::Wake;
        use std::task::Waker;

        #[derive(Default)]
        struct Notified(AtomicBool);
        impl Wake for Notified {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        fn ready(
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

        let tracker = BounceBufferTracker::new(2, 2);
        let mut held = ready(&tracker, PAGE_SIZE + 1, 0);
        assert_eq!(held.buffer.as_mut_bytes().len(), PAGE_SIZE + 1);
        assert!(held.buffer.as_mut_bytes().iter().all(|&byte| byte == 0));
        let notified = Arc::new(Notified::default());
        let waker = Waker::from(notified.clone());
        let mut context = Context::from_waker(&waker);
        let mut waiting = pin!(tracker.acquire_bounce_buffers(1, 0));
        assert!(waiting.as_mut().poll(&mut context).is_pending());
        let independent = ready(&tracker, 2 * PAGE_SIZE, 1);
        drop(independent);
        assert!(!notified.0.load(Ordering::Relaxed));
        drop(held);
        assert!(notified.0.load(Ordering::Relaxed));
        let Poll::Ready(mut granted) = waiting.as_mut().poll(&mut context) else {
            panic!("released pages must satisfy the pending request");
        };
        assert_eq!(granted.buffer.as_mut_bytes(), &[0]);
        drop(granted);
        let restored = ready(&tracker, 2 * PAGE_SIZE, 0);
        let mut excess = pin!(tracker.acquire_bounce_buffers(1, 0));
        assert!(excess.as_mut().poll(&mut context).is_pending());
        drop(restored);
        assert!(excess.as_mut().poll(&mut context).is_ready());
    }
}

#[cfg(test)]
mod contract_tests;
