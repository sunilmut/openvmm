// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Chained PRP list ordering and inaccessible PRP error unit tests.

use crate::PAGE_SIZE;
use crate::PAGE_SIZE64;
use crate::error::CommandResult;
use crate::prp::PrpRange;
use crate::spec;
use guestmem::GuestMemory;

const PAGES: usize = 515;
const BASE: u64 = 0x10000;

fn page_addr(i: usize) -> u64 {
    BASE + ((i * 17) % PAGES) as u64 * PAGE_SIZE64
}

fn setup_chained_prp_memory() -> GuestMemory {
    let mem = GuestMemory::allocate(BASE as usize + PAGES * PAGE_SIZE);
    let mut list = [0u64; 512];
    for (i, entry) in list[..511].iter_mut().enumerate() {
        *entry = page_addr(i + 1);
    }
    list[511] = 0x2000;
    mem.write_plain(0x1000, &list).unwrap();
    mem.write_plain(0x2000, &[page_addr(512), page_addr(513), page_addr(514)])
        .unwrap();
    for i in 0..PAGES {
        mem.fill_at(page_addr(i), (i % 251 + 1) as u8, PAGE_SIZE)
            .unwrap();
    }
    mem.fill_at(BASE - PAGE_SIZE64, 0x35, PAGE_SIZE).unwrap();
    mem
}

fn assert_all_pages(mem: &GuestMemory, expected: u8) {
    let mut page = [0; PAGE_SIZE];
    for i in 0..PAGES {
        mem.read_at(page_addr(i), &mut page).unwrap();
        assert_eq!(page, [expected; PAGE_SIZE]);
    }
}

// Test: Read, write, and zero through a chained out-of-order PRP list.
// Expected: Logical page order holds and pages outside the range stay intact.
#[test]
fn chained_prp_lists_preserve_logical_data_order() {
    let mem = setup_chained_prp_memory();
    let range = PrpRange::parse(&mem, PAGES * PAGE_SIZE, [page_addr(0), 0x1000]).unwrap();
    let mut bytes = vec![0; PAGES * PAGE_SIZE];
    range.read(&mem, &mut bytes).unwrap();
    for (i, page) in bytes.chunks_exact(PAGE_SIZE).enumerate() {
        assert!(page.iter().all(|&b| b == (i % 251 + 1) as u8));
    }
    bytes.fill(0x6a);
    range.write(&mem, &bytes).unwrap();
    assert_all_pages(&mem, 0x6a);
    range.zero(&mem, bytes.len()).unwrap();
    assert_all_pages(&mem, 0);
    let mut guard = [0; PAGE_SIZE];
    mem.read_at(BASE - PAGE_SIZE64, &mut guard).unwrap();
    assert_eq!(guard, [0x35; PAGE_SIZE]);
}

// Test: Parse a multi-page transfer whose PRP list lies outside guest RAM.
// Expected: Returns Data Transfer Error with an underlying memory source.
#[test]
fn inaccessible_prp_list_reports_data_transfer_error() {
    let mem = GuestMemory::allocate(4 * PAGE_SIZE);
    let err = PrpRange::parse(&mem, 3 * PAGE_SIZE, [0, 4 * PAGE_SIZE64])
        .err()
        .unwrap();
    assert!(std::error::Error::source(&err).is_some());
    assert_eq!(
        CommandResult::from(err).status,
        spec::Status::DATA_TRANSFER_ERROR
    );
}
