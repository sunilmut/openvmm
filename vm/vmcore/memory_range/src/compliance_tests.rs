// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

extern crate alloc;

use crate::MemoryRange;
use alloc::format;
use alloc::vec::Vec;
use test_with_tracing::test;

// Test: Limit aligned partitions while translating their alignment origin.
// Expected: The cap is applied in bytes, all input bytes appear once, and
//       cloning a partially consumed iterator preserves its remaining output.
#[test]
fn capped_aligned_subranges_preserve_offsets_and_iterator_state() {
    let mut ranges = crate::AlignedSubranges::new(MemoryRange::new(0x1000..0x601000))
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

    let pages: Vec<_> = crate::AlignedSubranges::new(MemoryRange::new(0..0x5000))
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
        crate::AlignedSubranges::new(MemoryRange::EMPTY)
            .with_max_range_len(0x1000)
            .next(),
        None
    );
}

// Test: Convert high page numbers and count lengths on either side of 2MB.
// Expected: Endpoints retain their high bits, page counts round upward only
//       for partial 2MB units, and checked errors retain both bad endpoints.
#[test]
fn high_page_conversions_and_rounded_counts_preserve_units() {
    let range = MemoryRange::from_4k_gpn_range(0x100000001..0x100000003);
    assert_eq!(range.start(), 0x100000001000);
    assert_eq!(range.end(), 0x100000003000);
    assert_eq!(range.start_4k_gpn(), 0x100000001);
    assert_eq!(range.end_4k_gpn(), 0x100000003);
    assert_eq!(
        core::ops::Range::<u64>::from(range),
        0x100000001000..0x100000003000
    );
    for (end, pages) in [(0, 0), (0x1ff000, 1), (0x200000, 1), (0x201000, 2)] {
        assert_eq!(MemoryRange::new(0..end).page_count_2m(), pages);
    }
    let error = MemoryRange::try_new(1..0x2001).unwrap_err();
    assert_eq!(
        format!("{error}"),
        "unaligned or invalid memory range: 0x1-0x2001"
    );
}

// Test: Exercise the documented constructor, alignment and split preconditions.
// Expected: Invalid order, alignment, overflow and split positions panic
//       rather than returning an invalid memory range.
#[test]
fn invalid_range_operations_reject_each_documented_precondition() {
    extern crate std;

    let operations: &[fn()] = &[
        || {
            MemoryRange::new(1..4096);
        },
        || {
            MemoryRange::new(0..4097);
        },
        || {
            MemoryRange::new(core::ops::Range {
                start: 8192,
                end: 4096,
            });
        },
        || {
            MemoryRange::bounding(core::ops::Range {
                start: 8192,
                end: 4096,
            });
        },
        || {
            MemoryRange::bounding(0..u64::MAX);
        },
        || {
            MemoryRange::bounding_aligned(0..4096, 0);
        },
        || {
            MemoryRange::bounding_aligned(0..4096, 3);
        },
        || {
            MemoryRange::from_4k_gpn_range(1 << 52..1 << 52);
        },
        || {
            MemoryRange::from_4k_gpn_range(0..1 << 52);
        },
        || {
            MemoryRange::from_4k_gpn_range(core::ops::Range { start: 2, end: 1 });
        },
        || {
            MemoryRange::new(0..4096).aligned_subrange(0);
        },
        || {
            MemoryRange::new(0..4096).aligned_subrange(3);
        },
        || {
            MemoryRange::new(0..4096).split_at_offset(1);
        },
        || {
            MemoryRange::new(0..4096).split_at_offset(8192);
        },
    ];
    for (index, operation) in operations.iter().enumerate() {
        assert!(std::panic::catch_unwind(operation).is_err(), "case {index}");
    }
}

// Test: Encode and decode a range using its stable protobuf field numbers.
// Expected: Wire bytes use byte addresses, decoding independently specified
//       bytes preserves endpoints, and truncated varints are rejected.
#[cfg(feature = "mesh")]
#[test]
fn protobuf_representation_preserves_stable_byte_endpoints() {
    let wire = [0x08, 0x80, 0x20, 0x10, 0x80, 0x60];
    assert_eq!(
        mesh_protobuf::encode(MemoryRange::new(0x1000..0x3000)),
        wire
    );
    let decoded: MemoryRange = mesh_protobuf::decode(&wire).unwrap();
    assert_eq!(decoded.start(), 0x1000);
    assert_eq!(decoded.end(), 0x3000);
    assert!(mesh_protobuf::decode::<MemoryRange>(&[0x08, 0x80]).is_err());
}

// Test: Inspect a range through the public diagnostic interface.
// Expected: The value is the canonical hexadecimal half-open byte range,
//       not page numbers or a private-field directory.
#[cfg(feature = "inspect")]
#[test]
fn inspection_reports_canonical_byte_range() {
    let range = MemoryRange::new(0x100000001000..0x100000003000);
    assert_eq!(
        inspect::inspect("", &range).results(),
        inspect::Node::Value("0x100000001000-0x100000003000".into())
    );
}
