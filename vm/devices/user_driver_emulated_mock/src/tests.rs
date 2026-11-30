// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

mod device_tests;
mod dma_tests;

// Test: Write through the payload subrange and DMA allocation and observe their shared full guest-memory backing, including exact half-range allocation capacity.
// Expected: Payload offsets start halfway through the guest range, DMA PFNs stay in the first half, all accessors see identical bytes, and allocation cannot consume the payload half.
#[test]
fn guest_payload_and_dma_views_share_bytes_without_crossing_halves() {
    for allow_dma in [false, true] {
        let memory = DeviceTestMemory::new(8, allow_dma, "shared-view-test");
        let guest = memory.guest_memory();
        let payload = memory.payload_mem();
        assert_eq!(guest.iova(PAGE_SIZE64), allow_dma.then_some(PAGE_SIZE64));
        assert_eq!(payload.iova(17), allow_dma.then_some(4 * PAGE_SIZE64 + 17));
        payload.write_plain(0, &0x91827364u32).unwrap();
        assert_eq!(
            guest.read_plain::<u32>(4 * PAGE_SIZE64).unwrap(),
            0x91827364
        );
        guest
            .write_plain(4 * PAGE_SIZE64 + PAGE_SIZE64 - 2, &0x12345678u32)
            .unwrap();
        assert_eq!(
            payload.read_plain::<u32>(PAGE_SIZE64 - 2).unwrap(),
            0x12345678
        );
        assert!(payload.read_plain::<u32>(4 * PAGE_SIZE64).is_err());
        let client = memory.dma_client();
        let allocation = client
            .allocate_dma_buffer(4 * PAGE_SIZE64 as usize)
            .unwrap();
        assert_eq!(allocation.len(), 4 * PAGE_SIZE64 as usize);
        assert_eq!(allocation.pfns().len(), 4);
        assert!(allocation.pfns().iter().all(|pfn| *pfn < 4));
        allocation.write_at(0, &[0, 0x91, 0xff, 0x20]);
        let address = allocation.pfns()[0] * PAGE_SIZE64;
        assert_eq!(
            guest.read_plain::<[u8; 4]>(address).unwrap(),
            [0, 0x91, 0xff, 0x20]
        );
        guest.write_plain(address + 1, &0x44u8).unwrap();
        let mut output = [0; 4];
        allocation.read_at(0, &mut output);
        assert_eq!(output, [0, 0x44, 0xff, 0x20]);
        assert!(client.allocate_dma_buffer(PAGE_SIZE64 as usize).is_err());
        assert_eq!(payload.read_plain::<u32>(0).unwrap(), 0x91827364);
    }
}

// Test: Exercise the smallest split and odd page counts, exhaust/reuse DMA
//       memory, and access the exact ends of the guest and payload views.
// Expected: Both halves use whole pages, the odd trailing page is guest-only,
//       invalid accesses report OutOfRange, and recycled DMA is zeroed without
//       changing the payload or the guest-only trailing page.
#[test]
fn split_boundaries_and_dma_reuse_preserve_unallocated_peers() {
    for pages in [2, 3, 9] {
        for allow_dma in [false, true] {
            let memory = DeviceTestMemory::new(pages, allow_dma, "split-boundaries");
            let guest = memory.guest_memory();
            let payload = memory.payload_mem();
            let half = pages / 2 * PAGE_SIZE64;
            let total = pages * PAGE_SIZE64;
            payload.write_at(0, &[0x91, 0x37]).unwrap();
            payload.write_at(half - 2, &[0xab, 0xcd]).unwrap();
            assert_eq!(guest.read_plain::<[u8; 2]>(half).unwrap(), [0x91, 0x37]);
            assert_eq!(
                guest.read_plain::<[u8; 2]>(2 * half - 2).unwrap(),
                [0xab, 0xcd]
            );
            assert_eq!(payload.iova(half - 1), allow_dma.then_some(2 * half - 1));
            for address in [half, half + PAGE_SIZE64 - 1] {
                assert_eq!(
                    payload.read_plain::<u8>(address).unwrap_err().kind(),
                    guestmem::GuestMemoryErrorKind::OutOfRange
                );
                assert_eq!(
                    payload.write_at(address, &[0xee]).unwrap_err().kind(),
                    guestmem::GuestMemoryErrorKind::OutOfRange
                );
            }
            guest.write_at(total - 1, &[0x5a]).unwrap();
            assert_eq!(
                guest.read_plain::<u8>(total).unwrap_err().kind(),
                guestmem::GuestMemoryErrorKind::OutOfRange
            );
            let client = memory.dma_client();
            let buffer = client.allocate_dma_buffer(half as usize).unwrap();
            let mut sorted = buffer.pfns().to_vec();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..pages / 2).collect::<Vec<_>>());
            buffer.write_at(0, &vec![0xff; half as usize]);
            assert!(client.allocate_dma_buffer(PAGE_SIZE64 as usize).is_err());
            drop(buffer);
            let recycled = client.allocate_dma_buffer(half as usize).unwrap();
            let mut bytes = vec![0x7e; half as usize];
            recycled.read_at(0, &mut bytes);
            assert_eq!(bytes, vec![0; half as usize]);
            let mut recycled_pfns = recycled.pfns().to_vec();
            recycled_pfns.sort_unstable();
            assert_eq!(recycled_pfns, sorted);
            assert_eq!(payload.read_plain::<[u8; 2]>(0).unwrap(), [0x91, 0x37]);
            let expected_tail = if pages % 2 == 0 {
                [0xab, 0x5a]
            } else {
                [0xab, 0xcd]
            };
            assert_eq!(
                payload.read_plain::<[u8; 2]>(half - 2).unwrap(),
                expected_tail
            );
            assert_eq!(guest.read_plain::<u8>(total - 1).unwrap(), 0x5a);
        }
    }
}
