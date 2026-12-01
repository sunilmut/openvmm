// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Memory-related abstractions.

// UNSAFETY: Manual pointer manipulation, dealing with mmap, and a signal handler.
#![expect(unsafe_code)]
#![expect(missing_docs)]
#![expect(clippy::undocumented_unsafe_blocks, clippy::missing_safety_doc)]

pub mod alloc;
pub mod unix;
pub mod windows;

cfg_select! {
    unix => {
        use unix as sys;
    }
    windows => {
        use windows as sys;
    }
}

pub use sys::AsMappableRef;
pub use sys::Mappable;
pub use sys::MappableRef;
pub use sys::SparseMapping;
pub use sys::alloc_shared_memory;
pub use sys::alloc_shared_memory_hugetlb;
pub use sys::copy_on_write::new_mappable_from_file_copy_on_write;
pub use sys::new_mappable_from_file;

use std::mem::MaybeUninit;
use std::sync::atomic::AtomicU8;
use thiserror::Error;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

#[derive(Debug, Error)]
pub enum SparseMappingError {
    #[error("out of bounds")]
    OutOfBounds,
    #[error(transparent)]
    Memory(trycopy::MemoryError),
}

/// Computes the reservation alignment for a mapping of `len` bytes.
///
/// Larger mappings are aligned to large-page boundaries (2 MB, then 1 GB) so
/// that they can back large pages without the caller having to ask. The result
/// is always at least `minimum_alignment` and at least the system page size.
///
/// Returns an error if `minimum_alignment` is not a power of two.
fn reservation_alignment(len: usize, minimum_alignment: usize) -> std::io::Result<usize> {
    if !minimum_alignment.is_power_of_two() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "alignment must be a power of two",
        ));
    }
    const SIZE_2M: usize = 0x200000;
    const SIZE_1G: usize = 0x40000000;
    let default_alignment = if len < SIZE_2M {
        SparseMapping::page_size()
    } else if len < SIZE_1G {
        SIZE_2M
    } else {
        SIZE_1G
    };
    Ok(default_alignment.max(minimum_alignment))
}

impl SparseMapping {
    /// Gets the supported page size for sparse mappings.
    pub fn page_size() -> usize {
        sys::page_size()
    }

    fn check(&self, offset: usize, len: usize) -> Result<(), SparseMappingError> {
        if self.len() < offset || self.len() - offset < len {
            return Err(SparseMappingError::OutOfBounds);
        }
        Ok(())
    }

    /// Reads a type `T` from `offset` in the sparse mapping using a single read instruction.
    ///
    /// Panics if `T` is not 1, 2, 4, or 8 bytes in size.
    pub fn read_volatile<T: FromBytes + Immutable + KnownLayout>(
        &self,
        offset: usize,
    ) -> Result<T, SparseMappingError> {
        assert!(self.is_local(), "cannot read from remote mappings");

        self.check(offset, size_of::<T>())?;
        // SAFETY: the bounds have been checked above.
        unsafe { trycopy::try_read_volatile(self.as_ptr().byte_add(offset).cast()) }
            .map_err(SparseMappingError::Memory)
    }

    /// Writes a type `T` at `offset` in the sparse mapping using a single write instruciton.
    ///
    /// Panics if `T` is not 1, 2, 4, or 8 bytes in size.
    pub fn write_volatile<T: IntoBytes + Immutable + KnownLayout>(
        &self,
        offset: usize,
        value: &T,
    ) -> Result<(), SparseMappingError> {
        assert!(self.is_local(), "cannot write to remote mappings");

        self.check(offset, size_of::<T>())?;
        // SAFETY: the bounds have been checked above.
        unsafe { trycopy::try_write_volatile(self.as_ptr().byte_add(offset).cast(), value) }
            .map_err(SparseMappingError::Memory)
    }

    /// Tries to write into the sparse mapping.
    pub fn write_at(&self, offset: usize, data: &[u8]) -> Result<(), SparseMappingError> {
        assert!(self.is_local(), "cannot write to remote mappings");

        self.check(offset, data.len())?;
        // SAFETY: the bounds have been checked above.
        unsafe {
            let dest = self.as_ptr().cast::<u8>().add(offset);
            trycopy::try_copy(data.as_ptr(), dest, data.len()).map_err(SparseMappingError::Memory)
        }
    }

    /// Tries to read from the sparse mapping.
    pub fn read_at(&self, offset: usize, data: &mut [u8]) -> Result<(), SparseMappingError> {
        assert!(self.is_local(), "cannot read from remote mappings");

        self.check(offset, data.len())?;
        // SAFETY: the bounds have been checked above.
        unsafe {
            let src = (self.as_ptr() as *const u8).add(offset);
            trycopy::try_copy(src, data.as_mut_ptr(), data.len())
                .map_err(SparseMappingError::Memory)
        }
    }

    /// Tries to read a type `T` from `offset`.
    pub fn read_plain<T: FromBytes + Immutable + KnownLayout>(
        &self,
        offset: usize,
    ) -> Result<T, SparseMappingError> {
        if matches!(size_of::<T>(), 1 | 2 | 4 | 8) {
            self.read_volatile(offset)
        } else {
            let mut obj = MaybeUninit::<T>::uninit();
            // SAFETY: `obj` is a valid target for writes.
            unsafe {
                self.read_at(
                    offset,
                    std::slice::from_raw_parts_mut(obj.as_mut_ptr().cast::<u8>(), size_of::<T>()),
                )?;
            }
            // SAFETY: `obj` was fully initialized by `read_at`.
            Ok(unsafe { obj.assume_init() })
        }
    }

    /// Tries to fill a region of the sparse mapping with `val`.
    pub fn fill_at(&self, offset: usize, val: u8, len: usize) -> Result<(), SparseMappingError> {
        assert!(self.is_local(), "cannot fill remote mappings");

        self.check(offset, len)?;
        // SAFETY: the bounds have been checked above.
        unsafe {
            let dest = self.as_ptr().cast::<u8>().add(offset);
            trycopy::try_write_bytes(dest, val, len).map_err(SparseMappingError::Memory)
        }
    }

    /// Gets a slice for accessing the mapped data directly.
    ///
    /// This is safe from a Rust memory model perspective, since the underlying
    /// VA is either mapped and is owned in a shared state by this object (in
    /// which case &[AtomicU8] access from multiple threads is fine), or the VA
    /// is not mapped but is reserved and so will not be mapped by another Rust
    /// object.
    ///
    /// In the latter case, actually accessing the data may cause a fault, which
    /// will likely lead to a process crash, so care must nonetheless be taken
    /// when using this method.
    pub fn atomic_slice(&self, start: usize, len: usize) -> &[AtomicU8] {
        assert!(self.len() >= start && self.len() - start >= len);
        // SAFETY: slice is within the mapped range
        unsafe { std::slice::from_raw_parts((self.as_ptr() as *const AtomicU8).add(start), len) }
    }
}

#[cfg(test)]
mod tests {
    mod copy_on_write;

    use super::*;
    use std::io::Write;
    use std::sync::atomic::Ordering;
    use test_with_tracing::test;

    static BUF: [u8; 65536] = [0xcc; 65536];

    // Test: Read and write each supported scalar width at nonzero offsets.
    // Expected: Typed access and native-endian bytes agree with the input values.
    #[test]
    fn test_typed_access_round_trip() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(2 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();

        mapping.write_volatile(page_size + 1, &0x12u8).unwrap();
        mapping.write_volatile(page_size + 2, &0x3456u16).unwrap();
        mapping
            .write_volatile(page_size + 4, &0x789abcdeu32)
            .unwrap();
        mapping
            .write_volatile(page_size + 8, &0x0123456789abcdefu64)
            .unwrap();

        assert_eq!(mapping.read_volatile::<u8>(page_size + 1).unwrap(), 0x12);
        assert_eq!(mapping.read_volatile::<u16>(page_size + 2).unwrap(), 0x3456);
        assert_eq!(
            mapping.read_volatile::<u32>(page_size + 4).unwrap(),
            0x789abcde
        );
        assert_eq!(
            mapping.read_volatile::<u64>(page_size + 8).unwrap(),
            0x0123456789abcdef
        );
        assert_eq!(mapping.read_plain::<u8>(page_size + 1).unwrap(), 0x12);
        assert_eq!(mapping.read_plain::<u16>(page_size + 2).unwrap(), 0x3456);
        assert_eq!(
            mapping.read_plain::<u32>(page_size + 4).unwrap(),
            0x789abcde
        );
        assert_eq!(
            mapping.read_plain::<u64>(page_size + 8).unwrap(),
            0x0123456789abcdef
        );

        let expected = [
            &[0x12][..],
            &0x3456u16.to_ne_bytes(),
            &0x789abcdeu32.to_ne_bytes(),
            &0x0123456789abcdefu64.to_ne_bytes(),
        ]
        .concat();
        let mut bytes = [0; 15];
        mapping.read_at(page_size + 1, &mut bytes).unwrap();
        assert_eq!(bytes.as_slice(), expected);
    }

    // Test: Read a nonscalar object spanning two allocated pages.
    // Expected: Every byte matches the independently supplied sequence.
    #[test]
    fn test_read_plain_large_object_across_pages() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(2 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        let pattern = std::array::from_fn::<_, 17, _>(|i| i as u8);
        mapping.write_at(page_size - 8, &pattern).unwrap();
        assert_eq!(
            mapping.read_plain::<[u8; 17]>(page_size - 8).unwrap(),
            pattern
        );
    }

    // Test: Access invalid offsets and empty ranges at and past the reservation.
    // Expected: Bounds errors leave contents intact; empty in-bounds access works.
    #[test]
    fn test_access_bounds_and_empty_ranges() {
        let mapping = SparseMapping::new(SparseMapping::page_size()).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        mapping.fill_at(0, 0xa5, mapping.len()).unwrap();

        for offset in [
            mapping.len() - 1,
            mapping.len(),
            mapping.len() + 1,
            usize::MAX,
        ] {
            assert!(matches!(
                mapping.read_at(offset, &mut [0; 2]),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.write_at(offset, &[0; 2]),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.fill_at(offset, 0, 2),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.read_volatile::<u16>(offset),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.write_volatile(offset, &0u16),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.read_plain::<[u8; 17]>(offset),
                Err(SparseMappingError::OutOfBounds)
            ));
        }

        mapping.read_at(mapping.len(), &mut []).unwrap();
        mapping.write_at(mapping.len(), &[]).unwrap();
        mapping.fill_at(mapping.len(), 0, 0).unwrap();
        for offset in [mapping.len() + 1, usize::MAX] {
            assert!(matches!(
                mapping.read_at(offset, &mut []),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.write_at(offset, &[]),
                Err(SparseMappingError::OutOfBounds)
            ));
            assert!(matches!(
                mapping.fill_at(offset, 0, 0),
                Err(SparseMappingError::OutOfBounds)
            ));
        }

        let mut bytes = vec![0; mapping.len()];
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0xa5; mapping.len()]);
    }

    // Test: Use fault-aware access across and inside an unmapped page, then remap.
    // Expected: Access returns memory errors and reallocation restores zero memory.
    #[test]
    fn test_unmapped_accesses_return_memory_errors() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(2 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        mapping.fill_at(0, 0xa5, mapping.len()).unwrap();
        mapping.unmap(page_size, page_size).unwrap();

        for offset in [page_size - 1, page_size] {
            assert!(matches!(
                mapping.read_at(offset, &mut [0; 2]),
                Err(SparseMappingError::Memory(_))
            ));
            assert!(matches!(
                mapping.write_at(offset, &[0; 2]),
                Err(SparseMappingError::Memory(_))
            ));
            assert!(matches!(
                mapping.fill_at(offset, 0, 2),
                Err(SparseMappingError::Memory(_))
            ));
            assert!(matches!(
                mapping.read_volatile::<u16>(offset),
                Err(SparseMappingError::Memory(_))
            ));
            assert!(matches!(
                mapping.write_volatile(offset, &0u16),
                Err(SparseMappingError::Memory(_))
            ));
            assert!(matches!(
                mapping.read_plain::<[u8; 17]>(offset),
                Err(SparseMappingError::Memory(_))
            ));
        }

        mapping.alloc(page_size, page_size).unwrap();
        assert_eq!(mapping.read_plain::<u16>(page_size).unwrap(), 0);
        mapping.write_volatile(page_size, &0x1234u16).unwrap();
        assert_eq!(mapping.read_plain::<u16>(page_size).unwrap(), 0x1234);
    }

    // Test: Mutate a nonzero-offset atomic slice and read the enclosing bytes.
    // Expected: Atomic updates share mapped storage without changing neighbors.
    #[test]
    fn test_atomic_slice_shares_mapping_contents() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(2 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        mapping.fill_at(page_size + 1, 0xa5, 2).unwrap();

        let slice = mapping.atomic_slice(page_size + 1, 2);
        assert_eq!(slice[0].load(Ordering::Relaxed), 0xa5);
        slice[0].store(0x12, Ordering::Relaxed);
        assert_eq!(slice[1].fetch_add(1, Ordering::Relaxed), 0xa5);
        let mut bytes = [0xff; 4];
        mapping.read_at(page_size, &mut bytes).unwrap();
        assert_eq!(bytes, [0, 0x12, 0xa6, 0]);
    }

    // Test: Read and attempt fault-aware writes to a read-only zero mapping.
    // Expected: Reads return zeros and failed writes leave all bytes unchanged.
    #[test]
    fn test_zero_mapping_rejects_writes() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(page_size).unwrap();
        mapping.map_zero(0, page_size).unwrap();

        let mut bytes = vec![0xff; page_size];
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0; page_size]);
        assert!(matches!(
            mapping.write_at(0, &[1]),
            Err(SparseMappingError::Memory(_))
        ));
        assert!(matches!(
            mapping.fill_at(0, 1, page_size),
            Err(SparseMappingError::Memory(_))
        ));
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0; page_size]);
    }

    // Test: Remove and restore write permission on only the second page.
    // Expected: Protection faults preserve data and the first page stays writable.
    #[cfg(unix)]
    #[test]
    fn test_set_writable_preserves_data_and_neighbors() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(2 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        mapping.fill_at(0, 0xa5, mapping.len()).unwrap();

        mapping.set_writable(page_size, page_size, false).unwrap();
        assert_eq!(mapping.read_plain::<u8>(page_size).unwrap(), 0xa5);
        assert!(matches!(
            mapping.write_volatile(page_size, &0u8),
            Err(SparseMappingError::Memory(_))
        ));
        mapping.write_volatile(0, &0x12u8).unwrap();
        mapping.set_writable(page_size, page_size, true).unwrap();
        assert_eq!(mapping.read_plain::<u8>(page_size).unwrap(), 0xa5);
        mapping.write_volatile(page_size, &0x34u8).unwrap();
        assert_eq!(mapping.read_plain::<u8>(page_size).unwrap(), 0x34);
        assert_eq!(mapping.read_plain::<u8>(0).unwrap(), 0x12);
    }

    // Test: Map distinct file offsets, close source handles and update an alias.
    // Expected: Views retain the selected bytes, sharing and read-only protection.
    #[test]
    fn test_shared_file_offsets_and_handle_lifetime() {
        // Windows section offsets must be aligned to its 64 KB allocation granularity.
        let granularity = SparseMapping::page_size().max(0x10000);
        let original = (0..3 * granularity)
            .map(|i| (i / granularity) as u8)
            .collect::<Vec<_>>();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&original).unwrap();
        let mappable = new_mappable_from_file(&file, true, false).unwrap();
        drop(file);

        let mapping = SparseMapping::new(2 * granularity).unwrap();
        mapping
            .map_file(0, granularity, &mappable, 0, false)
            .unwrap();
        mapping
            .map_file(
                granularity,
                granularity,
                &mappable,
                granularity as u64,
                true,
            )
            .unwrap();
        let read_only = SparseMapping::new(granularity).unwrap();
        read_only
            .map_file(0, granularity, &mappable, granularity as u64, false)
            .unwrap();
        drop(mappable);

        let mut bytes = vec![0xff; 2 * granularity];
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, original[..2 * granularity]);
        mapping.write_at(granularity + 7, &[0xaa, 0xbb]).unwrap();
        let mut shared_bytes = vec![0xff; granularity];
        read_only.read_at(0, &mut shared_bytes).unwrap();
        let mut expected = original[granularity..2 * granularity].to_vec();
        expected[7..9].copy_from_slice(&[0xaa, 0xbb]);
        assert_eq!(shared_bytes, expected);
        assert!(matches!(
            read_only.write_at(7, &[0]),
            Err(SparseMappingError::Memory(_))
        ));
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(&bytes[..granularity], &original[..granularity]);
        assert_eq!(&bytes[granularity..], expected);
    }

    // Test: Reserve zero-sized, misaligned and overflowing address ranges.
    // Expected: Every invalid reservation returns InvalidInput.
    #[cfg(unix)]
    #[test]
    fn test_reservation_rejects_invalid_size_and_alignment() {
        let high_bit = 1usize << (usize::BITS - 1);
        for (len, alignment) in [
            (0, 1),
            (SparseMapping::page_size(), 3),
            (usize::MAX, 1),
            (high_bit, high_bit),
        ] {
            assert_eq!(
                SparseMapping::new_with_minimum_alignment(len, alignment)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
    }

    // Test: Supply unaligned, overflowing and out-of-bounds mapping ranges.
    // Expected: InvalidInput errors preserve every byte of the existing mapping.
    #[test]
    fn test_invalid_mapping_ranges_preserve_contents() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(2 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        mapping.fill_at(0, 0xa5, mapping.len()).unwrap();
        let shmem = alloc_shared_memory(page_size, "invalid-ranges").unwrap();

        for (offset, len) in [
            (1, page_size),
            (0, page_size - 1),
            (mapping.len(), page_size),
            (usize::MAX - page_size + 1, page_size),
            (mapping.len() + page_size, 0),
        ] {
            let invalid_input = std::io::ErrorKind::InvalidInput;
            assert_eq!(
                mapping.alloc(offset, len).unwrap_err().kind(),
                invalid_input
            );
            assert_eq!(
                mapping.map_zero(offset, len).unwrap_err().kind(),
                invalid_input
            );
            assert_eq!(
                mapping.unmap(offset, len).unwrap_err().kind(),
                invalid_input
            );
            assert_eq!(
                mapping.commit(offset, len).unwrap_err().kind(),
                invalid_input
            );
            assert_eq!(
                mapping.decommit(offset, len).unwrap_err().kind(),
                invalid_input
            );
            assert_eq!(
                mapping
                    .map_file(offset, len, &shmem, 0, true)
                    .unwrap_err()
                    .kind(),
                invalid_input
            );
            #[cfg(unix)]
            assert_eq!(
                mapping.set_writable(offset, len, false).unwrap_err().kind(),
                invalid_input
            );
            #[cfg(target_os = "linux")]
            {
                assert_eq!(
                    mapping.madvise_hugepage(offset, len).unwrap_err().kind(),
                    invalid_input
                );
                assert_eq!(
                    mapping.mbind_at(offset, len, 0).unwrap_err().kind(),
                    invalid_input
                );
            }
        }

        for offset in [0, page_size, mapping.len()] {
            assert_eq!(
                mapping
                    .map_file(offset, 0, &shmem, 0, true)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }

        let mut bytes = vec![0; mapping.len()];
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0xa5; mapping.len()]);
    }

    // Test: Commit, decommit, advise and unmap empty Unix mapping ranges.
    // Expected: Supported empty operations preserve contents; unmap rejects them.
    #[cfg(unix)]
    #[test]
    fn test_zero_length_mapping_operations_preserve_contents() {
        let mapping = SparseMapping::new(SparseMapping::page_size()).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        mapping.fill_at(0, 0xa5, mapping.len()).unwrap();

        for offset in [0, mapping.len()] {
            mapping.commit(offset, 0).unwrap();
            mapping.decommit(offset, 0).unwrap();
            #[cfg(target_os = "linux")]
            mapping.madvise_hugepage(offset, 0).unwrap();
            assert_eq!(
                mapping.unmap(offset, 0).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
        }

        let mut bytes = vec![0; mapping.len()];
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0xa5; mapping.len()]);
    }

    // Test: Request hugetlb memory using non-power-of-two page sizes.
    // Expected: Validation rejects them before allocating from any hugepage pool.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_hugetlb_rejects_invalid_page_sizes() {
        for size in [0, 3, 0x200001] {
            assert_eq!(
                alloc_shared_memory_hugetlb(0x200000, "invalid-hugetlb", Some(size), None)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
    }

    fn test_with(range_size: usize) {
        let page_size = SparseMapping::page_size();

        let mapping = SparseMapping::new(range_size).unwrap();
        mapping.alloc(page_size, page_size).unwrap();
        let slice = unsafe {
            std::slice::from_raw_parts_mut(mapping.as_ptr().add(page_size).cast::<u8>(), page_size)
        };
        slice.copy_from_slice(&BUF[..page_size]);
        assert_eq!(slice, &BUF[..page_size]);
        mapping.unmap(page_size, page_size).unwrap();

        mapping.alloc(range_size - page_size, page_size).unwrap();
        let slice = unsafe {
            std::slice::from_raw_parts_mut(
                mapping.as_ptr().add(range_size - page_size).cast::<u8>(),
                page_size,
            )
        };
        slice.copy_from_slice(&BUF[..page_size]);
        assert_eq!(slice, &BUF[..page_size]);
        mapping.unmap(range_size - page_size, page_size).unwrap();
        drop(mapping);
    }

    // Test: Allocate and unmap pages near both ends of several sparse ranges.
    // Expected: Low and high offsets remain usable across alignment thresholds.
    #[test]
    fn test_sparse_mapping() {
        test_with(0x100000);
        test_with(0x200000);
        test_with(0x200000 + SparseMapping::page_size());
        test_with(0x40000000);
        test_with(0x40000000 + SparseMapping::page_size());
    }

    // Test: Reserve mappings with zero, small and large explicit alignments.
    // Expected: Zero is rejected and valid minimum alignment requirements hold.
    #[test]
    fn test_sparse_mapping_minimum_alignment() {
        SparseMapping::new_with_minimum_alignment(SparseMapping::page_size(), 0).unwrap_err();

        let mapping =
            SparseMapping::new_with_minimum_alignment(SparseMapping::page_size(), 1).unwrap();
        assert_eq!(mapping.as_ptr() as usize % SparseMapping::page_size(), 0);

        let alignment = 0x10000;
        let mapping =
            SparseMapping::new_with_minimum_alignment(SparseMapping::page_size(), alignment)
                .unwrap();
        assert_eq!(mapping.as_ptr() as usize % alignment, 0);

        // Alignments larger than the allocation granularity are honored on
        // both platforms.
        let alignment = 0x200000;
        let mapping =
            SparseMapping::new_with_minimum_alignment(SparseMapping::page_size(), alignment)
                .unwrap();
        assert_eq!(mapping.as_ptr() as usize % alignment, 0);
    }

    // Test: Reserve mappings at the small-page, 2 MB and 1 GB size thresholds.
    // Expected: Each reservation satisfies its documented default alignment.
    #[test]
    fn test_sparse_mapping_default_alignment() {
        // A small mapping only needs page alignment.
        let mapping = SparseMapping::new(SparseMapping::page_size()).unwrap();
        assert_eq!(mapping.as_ptr() as usize % SparseMapping::page_size(), 0);

        // Mappings of at least 2 MB are aligned to a 2 MB boundary so that they
        // can back large pages.
        let mapping = SparseMapping::new(0x200000).unwrap();
        assert_eq!(mapping.as_ptr() as usize % 0x200000, 0);

        // Mappings of at least 1 GB are aligned to a 1 GB boundary.
        let mapping = SparseMapping::new(0x40000000).unwrap();
        assert_eq!(mapping.as_ptr() as usize % 0x40000000, 0);
    }

    // Test: Allocate, unmap and file-map nested and overlapping address ranges.
    // Expected: File offsets survive splits and unaffected anonymous pages survive.
    #[test]
    fn test_overlapping_mappings() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(0x10 * page_size).unwrap();
        mapping.alloc(page_size, 0x4 * page_size).unwrap();
        mapping.alloc(page_size, 0x2 * page_size).unwrap();
        mapping.alloc(0x2 * page_size, 0x3 * page_size).unwrap();
        mapping.alloc(0, 0x10 * page_size).unwrap();
        mapping.fill_at(0, 0xa5, mapping.len()).unwrap();
        mapping.alloc(0x8 * page_size, 0x8 * page_size).unwrap();
        mapping.unmap(0xc * page_size, 0x2 * page_size).unwrap();
        mapping.alloc(0x9 * page_size, 0x4 * page_size).unwrap();
        mapping.unmap(0x3 * page_size, 0xb * page_size).unwrap();

        mapping.alloc(0x5 * page_size, 0x4 * page_size).unwrap();
        mapping.alloc(0x6 * page_size, 0x2 * page_size).unwrap();
        mapping.alloc(0x6 * page_size, page_size).unwrap();
        mapping.alloc(0x4 * page_size, 0x3 * page_size).unwrap();

        let shmem = alloc_shared_memory(0x4 * page_size, "test").unwrap();
        let backing_view = SparseMapping::new(4 * page_size).unwrap();
        backing_view
            .map_file(0, 4 * page_size, &shmem, 0, true)
            .unwrap();
        let backing_bytes = [0x11, 0x22, 0x33, 0x44]
            .into_iter()
            .flat_map(|byte| vec![byte; page_size])
            .collect::<Vec<_>>();
        backing_view.write_at(0, &backing_bytes).unwrap();
        mapping
            .map_file(0x5 * page_size, 0x4 * page_size, &shmem, 0, true)
            .unwrap();
        mapping
            .map_file(0x6 * page_size, 0x2 * page_size, &shmem, 0, true)
            .unwrap();
        mapping
            .map_file(0x6 * page_size, page_size, &shmem, 0, true)
            .unwrap();
        mapping
            .map_file(0x4 * page_size, 0x3 * page_size, &shmem, 0, true)
            .unwrap();

        let expected = [0x11, 0x22, 0x33, 0x22, 0x44]
            .into_iter()
            .flat_map(|byte| vec![byte; page_size])
            .collect::<Vec<_>>();
        let mut bytes = vec![0; 5 * page_size];
        mapping.read_at(4 * page_size, &mut bytes).unwrap();
        assert_eq!(bytes, expected);
        bytes.resize(3 * page_size, 0);
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0xa5; 3 * page_size]);
        bytes.resize(2 * page_size, 0xff);
        mapping.read_at(14 * page_size, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0; 2 * page_size]);
        let mut bytes = vec![0; 4 * page_size];
        backing_view.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, backing_bytes);
        drop(mapping);
    }

    // Test: Decommit the first of two written anonymous pages.
    // Expected: Unix refaults zeros and the unaffected second page keeps its data.
    #[test]
    fn test_decommit_zeros_pages() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(4 * page_size).unwrap();

        // Allocate and write a pattern.
        mapping.alloc(0, 4 * page_size).unwrap();
        let pattern = vec![0xABu8; page_size];
        mapping.write_at(0, &pattern).unwrap();
        mapping.write_at(page_size, &pattern).unwrap();

        // Verify data is present.
        let mut buf = vec![0u8; page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);

        // Decommit the first page.
        mapping.decommit(0, page_size).unwrap();

        // Read it back — should be zeros (on Linux, kernel gives zero pages;
        // on Windows, the page is decommitted so we skip this read there).
        #[cfg(unix)]
        {
            let mut buf = vec![0xFFu8; page_size];
            mapping.read_at(0, &mut buf).unwrap();
            assert!(
                buf.iter().all(|&b| b == 0),
                "decommitted page should be zeros"
            );
        }

        // Second page should still have its data.
        let mut buf2 = vec![0u8; page_size];
        mapping.read_at(page_size, &mut buf2).unwrap();
        assert_eq!(buf2, pattern);
    }

    // Test: Decommit and recommit a written anonymous page.
    // Expected: The page becomes accessible again with fresh zero contents.
    #[test]
    fn test_commit_after_decommit() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(4 * page_size).unwrap();

        // Allocate and write data.
        mapping.alloc(0, 4 * page_size).unwrap();
        let pattern = vec![0xCDu8; page_size];
        mapping.write_at(0, &pattern).unwrap();

        // Decommit then recommit.
        mapping.decommit(0, page_size).unwrap();
        mapping.commit(0, page_size).unwrap();

        // After recommit, the page should be accessible and zeroed.
        let mut buf = vec![0xFFu8; page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert!(
            buf.iter().all(|&b| b == 0),
            "recommitted page should be zeros"
        );
    }

    // Test: Recommit a written allocation and subranges of that allocation.
    // Expected: All originally written bytes remain unchanged.
    #[test]
    fn test_commit_idempotent() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(4 * page_size).unwrap();

        // Allocate (commit) pages.
        mapping.alloc(0, 4 * page_size).unwrap();
        let pattern = vec![0xEFu8; 4 * page_size];
        mapping.write_at(0, &pattern).unwrap();

        // Commit the same range again — should be a no-op, no error.
        mapping.commit(0, 4 * page_size).unwrap();
        mapping.commit(0, page_size).unwrap();
        mapping.commit(page_size, page_size).unwrap();

        let mut buf = vec![0u8; 4 * page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);
    }

    // Test: Advise a local anonymous range for THP, write it and decommit a page.
    // Expected: Bytes round-trip and decommitted pages refault as zeros.
    #[test]
    #[cfg(target_os = "linux")]
    fn test_madvise_hugepage() {
        let page_size = SparseMapping::page_size();
        let size = 2 * 1024 * 1024;
        let mapping = SparseMapping::new(size).unwrap();
        mapping.alloc(0, size).unwrap();

        mapping.madvise_hugepage(0, size).unwrap();

        // Memory should still work after the madvise.
        let pattern = vec![0xABu8; page_size];
        mapping.write_at(0, &pattern).unwrap();
        let mut buf = vec![0u8; page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);

        // Decommit should still zero pages with THP enabled.
        mapping.decommit(0, page_size).unwrap();
        #[cfg(unix)]
        {
            let mut buf = vec![0xFFu8; page_size];
            mapping.read_at(0, &mut buf).unwrap();
            assert!(
                buf.iter().all(|&b| b == 0),
                "decommitted page should be zeros even with THP"
            );
        }
    }

    // Test: Advise a task-owned shared-memory mapping for transparent huge pages.
    // Expected: Its bytes remain writable and readable regardless of THP backing.
    #[test]
    #[cfg(target_os = "linux")]
    fn test_madvise_hugepage_shared() {
        let page_size = SparseMapping::page_size();
        let size = 2 * 1024 * 1024;
        let shmem = alloc_shared_memory(size, "test-thp").unwrap();
        let mapping = SparseMapping::new(size).unwrap();
        mapping.map_file(0, size, &shmem, 0, true).unwrap();

        mapping.madvise_hugepage(0, size).unwrap();

        // Memory should still work after the madvise.
        let pattern = vec![0xABu8; page_size];
        mapping.write_at(0, &pattern).unwrap();
        let mut buf = vec![0u8; page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);
    }

    // Test: Allocate private pages with a process-local NUMA node-zero policy.
    // Expected: The allocated memory retains written bytes.
    #[test]
    #[cfg(any(target_os = "linux", windows))]
    fn test_alloc_numa_node0() {
        let page_size = SparseMapping::page_size();
        let size = 4 * page_size;
        let mapping = SparseMapping::new(size).unwrap();

        // Allocate with NUMA node 0 (always present).
        #[cfg(unix)]
        {
            mapping.alloc(0, size).unwrap();
            mapping.mbind_at(0, size, 0).unwrap();
        }
        #[cfg(windows)]
        mapping.alloc_numa(0, size, Some(0)).unwrap();

        // Memory should be accessible and writable.
        let pattern = vec![0xABu8; page_size];
        mapping.write_at(0, &pattern).unwrap();
        let mut buf = vec![0u8; page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);
    }

    // Test: Map task-owned shared memory with a local NUMA node-zero policy.
    // Expected: The mapped memory retains written bytes.
    #[test]
    #[cfg(any(target_os = "linux", windows))]
    fn test_map_file_numa_node0() {
        let page_size = SparseMapping::page_size();
        let size = 4 * page_size;
        let mapping = SparseMapping::new(size).unwrap();
        let shmem = alloc_shared_memory(size, "test-numa").unwrap();

        // Map with NUMA node 0 (always present).
        #[cfg(unix)]
        {
            mapping.map_file(0, size, &shmem, 0, true).unwrap();
            mapping.mbind_at(0, size, 0).unwrap();
        }
        #[cfg(windows)]
        mapping
            .map_file_numa(0, size, &shmem, 0, true, Some(0))
            .unwrap();

        // Memory should be accessible and writable.
        let pattern = vec![0xCDu8; page_size];
        mapping.write_at(0, &pattern).unwrap();
        let mut buf = vec![0u8; page_size];
        mapping.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, pattern);
    }

    // Test: Request a NUMA node beyond the supported node-number range.
    // Expected: Allocation policy reports an error instead of panicking.
    #[test]
    #[cfg(any(target_os = "linux", windows))]
    fn test_alloc_numa_invalid_node() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(page_size).unwrap();

        // A very large NUMA node number should fail with an error (not panic).
        let result = cfg_select! {
            unix => {{
                mapping.alloc(0, page_size).unwrap();
                mapping.mbind_at(0, page_size, 99999)
            }}
            windows => mapping.alloc_numa(0, page_size, Some(99999)),
        };
        assert!(result.is_err());
    }

    // Test: Replace, zero-map, unmap and reallocate an anonymous middle page.
    // Expected: Each replacement resets that page without changing its neighbors.
    #[test]
    fn replacing_anonymous_middle_page_preserves_neighbors() {
        let page_size = SparseMapping::page_size();
        let mapping = SparseMapping::new(3 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        let mut expected = [0x12, 0x34, 0x56]
            .into_iter()
            .flat_map(|byte| vec![byte; page_size])
            .collect::<Vec<_>>();
        mapping.write_at(0, &expected).unwrap();
        let mut bytes = vec![0xff; mapping.len()];

        mapping.alloc(page_size, page_size).unwrap();
        expected[page_size..2 * page_size].fill(0);
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, expected);

        mapping.fill_at(page_size, 0x78, page_size).unwrap();
        mapping.map_zero(page_size, page_size).unwrap();
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, expected);
        assert!(matches!(
            mapping.write_at(page_size, &[1]),
            Err(SparseMappingError::Memory(_))
        ));

        mapping.unmap(page_size, page_size).unwrap();
        assert!(matches!(
            mapping.read_at(page_size, &mut [0]),
            Err(SparseMappingError::Memory(_))
        ));
        mapping.alloc(page_size, page_size).unwrap();
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, expected);
        mapping.fill_at(page_size, 0x9a, page_size).unwrap();
        expected[page_size..2 * page_size].fill(0x9a);
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, expected);
    }

    // Test: Replace one shared view with private memory, then restore its alias.
    // Expected: The peer retains shared data and restoration sees its later writes,
    //       not the discarded private page or a neighboring backing-file page.
    #[test]
    fn replacing_shared_view_does_not_reset_backing_or_peer() {
        let granularity = SparseMapping::page_size().max(0x10000);
        let backing = alloc_shared_memory(3 * granularity, "replace-view").unwrap();
        let peer = SparseMapping::new(3 * granularity).unwrap();
        peer.map_file(0, peer.len(), &backing, 0, true).unwrap();
        let mut expected = [0x12, 0x34, 0x56]
            .into_iter()
            .flat_map(|byte| vec![byte; granularity])
            .collect::<Vec<_>>();
        peer.write_at(0, &expected).unwrap();
        let view = SparseMapping::new(granularity).unwrap();
        view.map_file(0, granularity, &backing, granularity as u64, true)
            .unwrap();
        view.alloc(0, granularity).unwrap();
        let mut bytes = vec![0xff; granularity];
        view.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0; granularity]);
        view.fill_at(0, 0xa5, granularity).unwrap();
        let mut peer_bytes = vec![0xff; peer.len()];
        peer.read_at(0, &mut peer_bytes).unwrap();
        assert_eq!(peer_bytes, expected);

        peer.fill_at(granularity, 0x78, granularity).unwrap();
        expected[granularity..2 * granularity].fill(0x78);
        view.unmap(0, granularity).unwrap();
        view.map_file(0, granularity, &backing, granularity as u64, true)
            .unwrap();
        drop(backing);
        view.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, vec![0x78; granularity]);
        view.write_at(granularity - 2, &[0xab, 0xcd]).unwrap();
        expected[2 * granularity - 2..2 * granularity].copy_from_slice(&[0xab, 0xcd]);
        drop(view);
        peer.read_at(0, &mut peer_bytes).unwrap();
        assert_eq!(peer_bytes, expected);
    }

    // Test: Attempt shared and private file mappings with invalid file offsets.
    // Expected: Unix rejects each offset and retains every existing mapped byte.
    #[cfg(unix)]
    #[test]
    fn invalid_file_offsets_preserve_existing_mapping() {
        let page_size = SparseMapping::page_size();
        let file = tempfile::tempfile().unwrap();
        file.set_len(page_size as u64).unwrap();
        let shared = new_mappable_from_file(&file, true, false).unwrap();
        let private = new_mappable_from_file_copy_on_write(&file).unwrap();
        let mapping = SparseMapping::new(3 * page_size).unwrap();
        mapping.alloc(0, mapping.len()).unwrap();
        let expected = [0x12, 0x34, 0x56]
            .into_iter()
            .flat_map(|byte| vec![byte; page_size])
            .collect::<Vec<_>>();
        mapping.write_at(0, &expected).unwrap();
        let mut bytes = vec![0; mapping.len()];
        for offset in [1, u64::MAX] {
            assert_eq!(
                mapping
                    .map_file(page_size, page_size, &shared, offset, true)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
            mapping.read_at(0, &mut bytes).unwrap();
            assert_eq!(bytes, expected);
            assert_eq!(
                mapping
                    .map_file_copy_on_write(page_size, page_size, &private, offset, true)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
            mapping.read_at(0, &mut bytes).unwrap();
            assert_eq!(bytes, expected);
        }
    }
}
