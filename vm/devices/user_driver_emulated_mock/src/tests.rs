// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

mod device_tests;
mod dma_tests;

const PAGE_BYTES: usize = PAGE_SIZE64 as usize;
const SHARED_TEST_PAGES: u64 = 8;
const HALF_TEST_PAGES: u64 = SHARED_TEST_PAGES / 2;
const PAYLOAD_IOVA_OFFSET: u64 = 17;
const SAMPLE_U32_A: u32 = 0x9182_7364;
const SAMPLE_U32_B: u32 = 0x1234_5678;
const DMA_PATTERN: [u8; 4] = [0, 0x91, 0xff, 0x20];
const DMA_PATCHED_BYTE: u8 = 0x44;
const DMA_PATCHED_PATTERN: [u8; 4] = [
    DMA_PATTERN[0],
    DMA_PATCHED_BYTE,
    DMA_PATTERN[2],
    DMA_PATTERN[3],
];
const SPLIT_PAGE_COUNTS: [u64; 3] = [2, 3, 9];
const PAYLOAD_HEAD_BYTES: [u8; 2] = [0x91, 0x37];
const PAYLOAD_TAIL_BYTES: [u8; 2] = [0xab, 0xcd];
const GUEST_TAIL_BYTE: u8 = 0x5a;

fn assert_block_all_zero(block: &user_driver::memory::MemoryBlock, len: usize) {
    let mut bytes = vec![0x7e; len];
    block.read_at(0, &mut bytes);
    assert_eq!(bytes, vec![0; len]);
}

fn read_block_array<const N: usize>(
    block: &user_driver::memory::MemoryBlock,
    offset: usize,
) -> [u8; N] {
    let mut out = [0u8; N];
    block.read_at(offset, &mut out);
    out
}

fn sorted_pfns(pfns: &[u64]) -> Vec<u64> {
    let mut sorted = pfns.to_vec();
    sorted.sort_unstable();
    sorted
}

fn assert_out_of_range(mem: &GuestMemory, addr: u64) {
    assert_eq!(
        mem.read_plain::<u8>(addr).unwrap_err().kind(),
        guestmem::GuestMemoryErrorKind::OutOfRange
    );
    assert_eq!(
        mem.write_at(addr, &[0xee]).unwrap_err().kind(),
        guestmem::GuestMemoryErrorKind::OutOfRange
    );
}

// Test: Write through payload and guest views across both allow_dma modes on
//       an 8-page DeviceTestMemory fixture.
// Expected: Payload starts at the upper half, IOVAs follow allow_dma, both
//       views see identical bytes, and past-the-end payload reads fail.
#[test]
fn payload_and_guest_views_share_upper_half_and_iova_policy() {
    let half_bytes = HALF_TEST_PAGES * PAGE_SIZE64;
    for allow_dma in [false, true] {
        let memory = DeviceTestMemory::new(SHARED_TEST_PAGES, allow_dma, "shared-view-test");
        let guest = memory.guest_memory();
        let payload = memory.payload_mem();
        assert_eq!(guest.iova(PAGE_SIZE64), allow_dma.then_some(PAGE_SIZE64));
        assert_eq!(
            payload.iova(PAYLOAD_IOVA_OFFSET),
            allow_dma.then_some(half_bytes + PAYLOAD_IOVA_OFFSET)
        );
        payload.write_plain(0, &SAMPLE_U32_A).unwrap();
        assert_eq!(guest.read_plain::<u32>(half_bytes).unwrap(), SAMPLE_U32_A);
        guest
            .write_plain(half_bytes + PAGE_SIZE64 - 2, &SAMPLE_U32_B)
            .unwrap();
        assert_eq!(
            payload.read_plain::<u32>(PAGE_SIZE64 - 2).unwrap(),
            SAMPLE_U32_B
        );
        assert!(payload.read_plain::<u32>(half_bytes).is_err());
    }
}

// Test: Allocate the entire lower half as DMA across both allow_dma modes and
//       exchange bytes with the guest view.
// Expected: DMA PFNs stay strictly in the lower half, guest and DMA views
//       alias identically, further allocation fails, and payload is intact.
#[test]
fn dma_allocation_stays_in_lower_half_and_shares_guest_bytes() {
    let alloc_len = (HALF_TEST_PAGES as usize) * PAGE_BYTES;
    for allow_dma in [false, true] {
        let memory = DeviceTestMemory::new(SHARED_TEST_PAGES, allow_dma, "dma-half-test");
        let (guest, payload) = (memory.guest_memory(), memory.payload_mem());
        payload.write_plain(0, &SAMPLE_U32_A).unwrap();
        let client = memory.dma_client();
        let allocation = client.allocate_dma_buffer(alloc_len).unwrap();
        assert_eq!(allocation.len(), alloc_len);
        assert_eq!(allocation.pfns().len(), HALF_TEST_PAGES as usize);
        assert!(allocation.pfns().iter().all(|&pfn| pfn < HALF_TEST_PAGES));
        allocation.write_at(0, &DMA_PATTERN);
        let address = allocation.pfns()[0] * PAGE_SIZE64;
        assert_eq!(guest.read_plain::<[u8; 4]>(address).unwrap(), DMA_PATTERN);
        guest.write_plain(address + 1, &DMA_PATCHED_BYTE).unwrap();
        let mut output = [0; 4];
        allocation.read_at(0, &mut output);
        assert_eq!(output, DMA_PATCHED_PATTERN);
        assert!(client.allocate_dma_buffer(PAGE_BYTES).is_err());
        assert_eq!(payload.read_plain::<u32>(0).unwrap(), SAMPLE_U32_A);
    }
}

// Test: Exercise smallest even and odd page counts at the exact ends of the
//       payload and guest views.
// Expected: Payload covers whole pages, odd trailing pages remain guest-only,
//       and past-the-end reads/writes return GuestMemoryErrorKind::OutOfRange.
#[test]
fn split_page_bounds_enforce_out_of_range_and_odd_trailing_page() {
    for pages in SPLIT_PAGE_COUNTS {
        for allow_dma in [false, true] {
            let memory = DeviceTestMemory::new(pages, allow_dma, "split-bounds");
            let (guest, payload) = (memory.guest_memory(), memory.payload_mem());
            let (half, total) = ((pages / 2) * PAGE_SIZE64, pages * PAGE_SIZE64);
            payload.write_at(0, &PAYLOAD_HEAD_BYTES).unwrap();
            payload.write_at(half - 2, &PAYLOAD_TAIL_BYTES).unwrap();
            assert_eq!(
                guest.read_plain::<[u8; 2]>(half).unwrap(),
                PAYLOAD_HEAD_BYTES
            );
            assert_eq!(
                guest.read_plain::<[u8; 2]>(2 * half - 2).unwrap(),
                PAYLOAD_TAIL_BYTES
            );
            assert_eq!(payload.iova(half - 1), allow_dma.then_some(2 * half - 1));
            assert_out_of_range(&payload, half);
            assert_out_of_range(&payload, half + PAGE_SIZE64 - 1);
            guest.write_at(total - 1, &[GUEST_TAIL_BYTE]).unwrap();
            assert_out_of_range(&guest, total);
        }
    }
}

// Test: Exhaust, dirty, drop, and reallocate the full DMA half for even and
//       odd page counts while payload and trailing guest bytes hold sentinels.
// Expected: Recycled DMA memory is zeroed with the same PFN set, and neither
//       payload bytes nor the odd guest-only trailing byte are disturbed.
#[test]
fn recycled_dma_pages_are_zeroed_without_touching_peers() {
    for pages in SPLIT_PAGE_COUNTS {
        let memory = DeviceTestMemory::new(pages, true, "dma-reuse");
        let (guest, payload) = (memory.guest_memory(), memory.payload_mem());
        let (half, total) = ((pages / 2) * PAGE_SIZE64, pages * PAGE_SIZE64);
        payload.write_at(0, &PAYLOAD_HEAD_BYTES).unwrap();
        payload.write_at(half - 2, &PAYLOAD_TAIL_BYTES).unwrap();
        guest.write_at(total - 1, &[GUEST_TAIL_BYTE]).unwrap();
        let client = memory.dma_client();
        let buffer = client.allocate_dma_buffer(half as usize).unwrap();
        let expected_pfns: Vec<u64> = (0..pages / 2).collect();
        assert_eq!(sorted_pfns(buffer.pfns()), expected_pfns);
        buffer.write_at(0, &vec![0xff; half as usize]);
        assert!(client.allocate_dma_buffer(PAGE_BYTES).is_err());
        drop(buffer);
        let recycled = client.allocate_dma_buffer(half as usize).unwrap();
        assert_block_all_zero(&recycled, half as usize);
        assert_eq!(sorted_pfns(recycled.pfns()), expected_pfns);
        let got_head = payload.read_plain::<[u8; 2]>(0).unwrap();
        assert_eq!(got_head, PAYLOAD_HEAD_BYTES);
        let tail = if pages % 2 == 0 {
            [PAYLOAD_TAIL_BYTES[0], GUEST_TAIL_BYTE]
        } else {
            PAYLOAD_TAIL_BYTES
        };
        assert_eq!(payload.read_plain::<[u8; 2]>(half - 2).unwrap(), tail);
        assert_eq!(guest.read_plain::<u8>(total - 1).unwrap(), GUEST_TAIL_BYTE);
    }
}
