// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Reference-guided scattered range overlap and partial-fault progress tests.

use super::GuestMemory;
use super::PAGE_SIZE;
use crate::AccessError;
use crate::MemoryRead;
use crate::MemoryWrite;
use crate::PagedRange;
use crate::ranges::GuestMemoryView;
use crate::ranges::PagedRanges;
use test_with_tracing::test;

// Test: Stream distinct bytes into overlapping guest ranges, then gather them.
// Expected: Later writes win at aliases, reads keep order, and guards survive.
#[test]
fn overlapping_ranges_preserve_sequential_copy_order() {
    let memory = GuestMemory::allocate(PAGE_SIZE);
    memory.fill_at(0, 0xa5, PAGE_SIZE).unwrap();
    let pages = [0];
    let first = PagedRange::new(4, 6, &pages).unwrap();
    let second = PagedRange::new(6, 6, &pages).unwrap();
    let mut writer = PagedRanges::new([first, second]).writer(&memory);
    writer
        .write(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])
        .unwrap();
    assert_eq!(writer.len(), 0);
    let mut actual = vec![0; PAGE_SIZE];
    memory.read_at(0, &mut actual).unwrap();
    let mut expected = vec![0xa5; PAGE_SIZE];
    expected[4..12].copy_from_slice(&[1, 2, 7, 8, 9, 10, 11, 12]);
    assert_eq!(actual, expected);
    let mut reader = PagedRanges::new([first, second]).reader(&memory);
    let mut gathered = [0; 12];
    reader.read(&mut gathered[..5]).unwrap();
    assert_eq!(reader.len(), 7);
    reader.read(&mut gathered[5..]).unwrap();
    assert_eq!(
        (reader.len(), gathered),
        (0, [1, 2, 7, 8, 9, 10, 7, 8, 9, 10, 11, 12])
    );
}

// Test: Fault on the second range after reading a valid first range.
// Expected: Completed range stays consumed; skipping fault reads tail range.
#[test]
fn later_range_read_fault_retains_completed_progress() {
    let memory = GuestMemory::allocate(PAGE_SIZE);
    memory.fill_at(0, 0xa5, PAGE_SIZE).unwrap();
    memory.write_at(0, &[0x11, 0x22, 0x33, 0x44]).unwrap();
    let pages = [0, 1];
    let first = PagedRange::new(0, 2, &pages[..1]).unwrap();
    let missing = PagedRange::new(0, 2, &pages[1..]).unwrap();
    let last = PagedRange::new(2, 2, &pages[..1]).unwrap();
    let mut reader = PagedRanges::new([first, missing, last]).reader(&memory);
    let mut output = [0xcc; 6];
    assert!(matches!(
        reader.read(&mut output),
        Err(AccessError::Memory(_))
    ));
    assert_eq!(
        (output, reader.len()),
        ([0x11, 0x22, 0xcc, 0xcc, 0xcc, 0xcc], 4)
    );
    assert!(matches!(
        reader.read(&mut output[2..4]),
        Err(AccessError::Memory(_))
    ));
    assert_eq!(reader.len(), 4);
    reader.skip(2).unwrap();
    reader.read(&mut output[4..]).unwrap();
    assert_eq!(
        (output, reader.len()),
        ([0x11, 0x22, 0xcc, 0xcc, 0x33, 0x44], 0)
    );
}

// Test: Fault on the second range after writing a valid first range.
// Expected: First range writes persist and retries keep the faulting cursor.
#[test]
fn later_range_write_fault_retains_completed_progress() {
    let memory = GuestMemory::allocate(PAGE_SIZE);
    memory.fill_at(0, 0xa5, PAGE_SIZE).unwrap();
    memory.write_at(0, &[0x11, 0x22, 0x33, 0x44]).unwrap();
    let pages = [0, 1];
    let first = PagedRange::new(0, 2, &pages[..1]).unwrap();
    let missing = PagedRange::new(0, 2, &pages[1..]).unwrap();
    let last = PagedRange::new(2, 2, &pages[..1]).unwrap();
    let mut writer = PagedRanges::new([first, missing, last]).writer(&memory);
    assert!(matches!(
        writer.write(&[1, 2, 3, 4, 5, 6]),
        Err(AccessError::Memory(_))
    ));
    assert_eq!(writer.len(), 4);
    assert!(matches!(writer.write(&[7, 8]), Err(AccessError::Memory(_))));
    assert_eq!(writer.len(), 4);
    let mut expected = vec![0xa5; PAGE_SIZE];
    expected[..4].copy_from_slice(&[1, 2, 0x33, 0x44]);
    let mut actual = vec![0; PAGE_SIZE];
    memory.read_at(0, &mut actual).unwrap();
    assert_eq!(actual, expected);
}
