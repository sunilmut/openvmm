// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest memory region sorting, VA translation, and validation unit tests.

use super::*;
use std::os::unix::fs::FileExt;
use test_with_tracing::test;

fn region(gpa: u64, size: u64, va: u64, offset: u64) -> VhostUserMemoryRegion {
    VhostUserMemoryRegion {
        guest_phys_addr: gpa,
        memory_size: size,
        userspace_addr: va,
        mmap_offset: offset,
    }
}

fn build_two_regions() -> (std::fs::File, std::fs::File, VhostUserMemory) {
    let low = tempfile::tempfile().unwrap();
    low.set_len(0x2000).unwrap();
    low.write_all_at(&[0x12, 0x34], 0x1000).unwrap();
    let high = tempfile::tempfile().unwrap();
    high.set_len(0x3000).unwrap();
    high.write_all_at(&[0x56], 0x2fff).unwrap();
    let memory = build_guest_memory(vec![
        (
            region(0x5000, 0x1000, 0x90000, 0x2000),
            high.try_clone().unwrap().into(),
        ),
        (
            region(0x2000, 0x1000, 0x80000, 0x1000),
            low.try_clone().unwrap().into(),
        ),
    ])
    .unwrap();
    (low, high, memory)
}

// Test: Map unsorted regions with file offsets and a GPA hole.
// Expected: Regions sort cleanly, aliases reflect writes, holes fail cleanly.
#[test]
fn unsorted_regions_preserve_offsets_aliases_and_exclusive_bounds() {
    let (low, high, memory) = build_two_regions();
    let gpas: Vec<_> = memory.regions.iter().map(|r| r.guest_phys_addr).collect();
    assert_eq!(gpas, [0x2000, 0x5000]);
    for (va, gpa, expected) in [(0x80000, 0x2000, 0x12u8), (0x90fff, 0x5fff, 0x56)] {
        assert_eq!(va_to_gpa(&memory.regions, va).unwrap(), gpa);
        assert_eq!(memory.guest_memory.read_plain::<u8>(gpa).unwrap(), expected);
    }
    assert_eq!(va_to_gpa(&memory.regions, 0x80fff).unwrap(), 0x2fff);
    assert_eq!(va_to_gpa(&memory.regions, 0x90000).unwrap(), 0x5000);
    for va in [0x7ffff, 0x81000, 0x8ffff, 0x91000, u64::MAX] {
        assert!(matches!(va_to_gpa(&memory.regions, va), Err(UnmappedVa { va: v }) if v == va));
    }
    for gpa in [0, 0x1fff, 0x3000, 0x4fff, 0x6000] {
        let err = memory.guest_memory.read_plain::<u8>(gpa).unwrap_err();
        assert!(err.to_string().contains("read error"), "{gpa:#x}: {err}");
    }
    memory.guest_memory.write_plain(0x2001, &0xabu8).unwrap();
    let mut bytes = [0; 2];
    low.read_exact_at(&mut bytes, 0x1000).unwrap();
    assert_eq!(bytes, [0x12, 0xab]);
    high.write_all_at(&[0xcd], 0x2000).unwrap();
    assert_eq!(memory.guest_memory.read_plain::<u8>(0x5000).unwrap(), 0xcd);
}

fn build_with_backing(regions: Vec<VhostUserMemoryRegion>) -> Result<VhostUserMemory, MemoryError> {
    let file = tempfile::tempfile().unwrap();
    file.set_len(0x3000).unwrap();
    let pairs = regions
        .into_iter()
        .map(|r| (r, file.try_clone().unwrap().into()))
        .collect();
    build_guest_memory(pairs)
}

// Test: Build empty, overflowing, unaligned, and overlapping memory tables.
// Expected: Empty exposes nothing; invalid layouts return typed MemoryErrors.
#[test]
fn empty_and_invalid_tables_do_not_expose_memory() {
    let empty = build_guest_memory(Vec::new()).unwrap();
    let err = empty.guest_memory.read_plain::<u8>(0).unwrap_err();
    assert!(err.to_string().contains("read error"));
    assert!(matches!(
        va_to_gpa(&empty.regions, 0),
        Err(UnmappedVa { va: 0 })
    ));
    assert!(matches!(
        build_with_backing(vec![region(u64::MAX - 0xfff, 0x1000, 0, 0)]),
        Err(MemoryError::RegionOverflow { gpa, size: 0x1000 }) if gpa == u64::MAX - 0xfff
    ));
    for r in [region(1, 0x1000, 0, 0), region(0, 0xfff, 0, 0)] {
        assert!(matches!(
            build_with_backing(vec![r]),
            Err(MemoryError::InvalidRange(_))
        ));
    }
    assert!(matches!(
        build_with_backing(vec![region(0x1000, 0x1000, 0, 0), region(0, 0x2000, 0, 0)]),
        Err(MemoryError::OverlappingRegions { a, b })
            if a == MemoryRange::new(0..0x2000) && b == MemoryRange::new(0x1000..0x2000)
    ));
}
