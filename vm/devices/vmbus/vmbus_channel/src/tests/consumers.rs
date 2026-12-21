// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Discontiguous GPADL ring memory ordering and page-isolation tests.

use super::*;

// Test: Copy ring data across page and wrap boundaries of out-of-order pages.
// Expected: Logical order follows GPADL, keeping control/other pages intact.
#[test]
fn discontiguous_ring_pages_preserve_packet_order_and_control_isolation() {
    let memory = GuestMemory::allocate(12 * 4096);
    memory.fill_at(0, 0xa5, 12 * 4096).unwrap();
    let map = GpadlMap::new();
    let range = MultiPagedRangeBuf::from_range_buffer(1, vec![4 * 4096, 9, 5, 2, 7]).unwrap();
    map.add(GpadlId(7), range);
    let aligned = AlignedGpadlView::new(map.view().map(GpadlId(7)).unwrap()).unwrap();
    let ring = GpadlRingMem::new(aligned, &memory).unwrap();
    let payload: [u8; 24] = std::array::from_fn(|i| 0x80 + i as u8);
    for (offset, tail_page, head_page) in [(4088, 5, 2), (12280, 7, 5)] {
        ring.write_aligned(offset, &payload);
        let tail = memory
            .read_plain::<[u8; 8]>(tail_page * 4096 + 4088)
            .unwrap();
        assert_eq!(tail, payload[..8]);
        let head = memory.read_plain::<[u8; 16]>(head_page * 4096).unwrap();
        assert_eq!(head, payload[8..]);
        let mut aligned_buf = [0; 24];
        ring.read_aligned(offset, &mut aligned_buf);
        assert_eq!(aligned_buf, payload);
        let mut unaligned = [0; 22];
        ring.read_at(offset + 1, &mut unaligned);
        assert_eq!(unaligned, payload[1..23]);
    }
    assert_eq!(memory.read_plain::<[u8; 16]>(9 * 4096).unwrap(), [0xa5; 16]);
    assert_eq!(memory.read_plain::<[u8; 16]>(0).unwrap(), [0xa5; 16]);
}
