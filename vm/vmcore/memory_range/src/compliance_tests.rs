// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

extern crate alloc;

use crate::AlignedSubranges;
use crate::MemoryRange;
use alloc::format;
use alloc::vec::Vec;
use test_with_tracing::test;

const PAGE_4K: u64 = 0x1000;
const PAGE_2M: u64 = 0x20_0000;
const HIGH_GPN_START: u64 = 0x1_0000_0001;
const HIGH_GPN_END: u64 = 0x1_0000_0003;
const MAX_4K_GPN: u64 = 1 << 52;
#[cfg(feature = "mesh")]
const PROTO_RANGE_WIRE: [u8; 6] = [0x08, 0x80, 0x20, 0x10, 0x80, 0x60];
#[cfg(feature = "mesh")]
const PROTO_TRUNCATED_WIRE: [u8; 2] = [0x08, 0x80];

const INVALID_RANGE_OPERATIONS: &[fn()] = &[
    || {
        MemoryRange::new(1..PAGE_4K);
    },
    || {
        MemoryRange::new(0..PAGE_4K + 1);
    },
    || {
        MemoryRange::new(core::ops::Range {
            start: 2 * PAGE_4K,
            end: PAGE_4K,
        });
    },
    || {
        MemoryRange::bounding(core::ops::Range {
            start: 2 * PAGE_4K,
            end: PAGE_4K,
        });
    },
    || {
        MemoryRange::bounding(0..u64::MAX);
    },
    || {
        MemoryRange::bounding_aligned(0..PAGE_4K, 0);
    },
    || {
        MemoryRange::bounding_aligned(0..PAGE_4K, 3);
    },
    || {
        MemoryRange::from_4k_gpn_range(MAX_4K_GPN..MAX_4K_GPN);
    },
    || {
        MemoryRange::from_4k_gpn_range(0..MAX_4K_GPN);
    },
    || {
        MemoryRange::from_4k_gpn_range(core::ops::Range { start: 2, end: 1 });
    },
    || {
        MemoryRange::new(0..PAGE_4K).aligned_subrange(0);
    },
    || {
        MemoryRange::new(0..PAGE_4K).aligned_subrange(3);
    },
    || {
        MemoryRange::new(0..PAGE_4K).split_at_offset(1);
    },
    || {
        MemoryRange::new(0..PAGE_4K).split_at_offset(2 * PAGE_4K);
    },
];

// Test: Limit aligned partitions with a shifted alignment origin and clone the
// iterator mid-stream.
// Expected: Subranges respect the byte cap and origin offset, and the cloned
// iterator yields the exact remaining sequence.
#[test]
fn capped_aligned_subranges_preserve_offsets_and_clone_state() {
    let mut ranges = AlignedSubranges::new(MemoryRange::new(0x1000..0x601000))
        .with_offset(0x1ff000)
        .with_max_range_len(0x300000);
    assert_eq!(ranges.next(), Some(MemoryRange::new(0x1000..0x201000)));
    let cloned = ranges.clone();
    let expected = [
        MemoryRange::new(0x201000..0x401000),
        MemoryRange::new(0x401000..0x601000),
    ];
    assert!(cloned.eq(expected));
    for range in expected {
        assert_eq!(ranges.next(), Some(range));
    }
    assert_eq!(ranges.next(), None);
    assert_eq!(ranges.next(), None);
}

// Test: Cap aligned subranges on a small multi-page range and an empty range.
// Expected: Nonempty input partitions cleanly at the byte cap, and empty input
// produces no subranges.
#[test]
fn capped_aligned_subranges_split_pages_and_handle_empty_range() {
    let pages: Vec<_> = AlignedSubranges::new(MemoryRange::new(0..0x5000))
        .with_max_range_len(0x2000)
        .collect();
    assert_eq!(
        pages,
        [
            MemoryRange::new(0..0x2000),
            MemoryRange::new(0x2000..0x4000),
            MemoryRange::new(0x4000..0x5000),
        ]
    );
    assert_eq!(
        AlignedSubranges::new(MemoryRange::EMPTY)
            .with_max_range_len(PAGE_4K)
            .next(),
        None
    );
}

// Test: Convert high 4K page numbers, format high byte ranges, and count 2MB
// units on either side of the boundary.
// Expected: High bits survive conversion and formatting, 2MB counts round up
// only for partial units, and checked errors format both endpoints.
#[test]
fn high_page_conversions_and_rounded_counts_preserve_units() {
    let range = MemoryRange::from_4k_gpn_range(HIGH_GPN_START..HIGH_GPN_END);
    assert_eq!(range.start(), HIGH_GPN_START * PAGE_4K);
    assert_eq!(range.end(), HIGH_GPN_END * PAGE_4K);
    assert_eq!(
        (range.start_4k_gpn(), range.end_4k_gpn()),
        (HIGH_GPN_START, HIGH_GPN_END)
    );
    assert_eq!(
        core::ops::Range::<u64>::from(range),
        HIGH_GPN_START * PAGE_4K..HIGH_GPN_END * PAGE_4K
    );
    assert_eq!(format!("{range}"), "0x100000001000-0x100000003000");
    for (end, pages) in [
        (0, 0),
        (PAGE_2M - PAGE_4K, 1),
        (PAGE_2M, 1),
        (PAGE_2M + PAGE_4K, 2),
    ] {
        assert_eq!(MemoryRange::new(0..end).page_count_2m(), pages);
    }
    let error = MemoryRange::try_new(1..0x2001).unwrap_err();
    assert_eq!(
        format!("{error}"),
        "unaligned or invalid memory range: 0x1-0x2001"
    );
}

// Test: Exercise documented constructor, alignment, and split preconditions.
// Expected: Invalid order, alignment, overflow, and split positions panic
// rather than constructing an invalid range.
#[test]
fn invalid_range_operations_reject_each_documented_precondition() {
    extern crate std;

    for (index, operation) in INVALID_RANGE_OPERATIONS.iter().enumerate() {
        assert!(std::panic::catch_unwind(operation).is_err(), "case {index}");
    }
}

// Test: Encode and decode a range using its stable protobuf field numbers.
// Expected: Wire bytes use byte addresses, decoding explicit bytes preserves
// endpoints, and truncated varints return an error.
#[cfg(feature = "mesh")]
#[test]
fn protobuf_representation_preserves_stable_byte_endpoints() {
    assert_eq!(
        mesh_protobuf::encode(MemoryRange::new(0x1000..0x3000)),
        PROTO_RANGE_WIRE
    );
    let decoded: MemoryRange = mesh_protobuf::decode(&PROTO_RANGE_WIRE).unwrap();
    assert_eq!((decoded.start(), decoded.end()), (0x1000, 0x3000));
    assert!(mesh_protobuf::decode::<MemoryRange>(&PROTO_TRUNCATED_WIRE).is_err());
}
