// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

extern crate alloc;

use crate::MemoryRange;
use crate::RangeWalkResult;
use crate::walk_ranges;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use test_with_tracing::test;

const PAGE_4K: u64 = 0x1000;
const PAGE_2M: u64 = 0x20_0000;
const TWO_PAGE_START: u64 = PAGE_4K;
const TWO_PAGE_END: u64 = 3 * PAGE_4K;
const WALK_WINDOW_PAGES: u64 = 4;
const WALK_PROBE_OFFSET: u64 = 17;

fn tagged_ranges_for_mask(base: u64, mask: u8, tag: &str) -> Vec<(MemoryRange, &str)> {
    let mut ranges = vec![(MemoryRange::EMPTY, tag)];
    for page in 0..WALK_WINDOW_PAGES {
        if mask & (1 << page) != 0 {
            ranges.push((
                MemoryRange::from_4k_gpn_range(base + page..base + page + 1),
                tag,
            ));
        }
    }
    ranges.push((
        MemoryRange::new(MemoryRange::MAX_ADDRESS..MemoryRange::MAX_ADDRESS),
        tag,
    ));
    ranges
}

fn assert_walk_partition(
    output: &[(MemoryRange, RangeWalkResult<&str, &str>)],
    base: u64,
    left_mask: u8,
    right_mask: u8,
) {
    let mut end = 0;
    for (range, kind) in output {
        assert_eq!(range.start(), end);
        assert!(!range.is_empty());
        end = range.end();
        if range.end_4k_gpn() <= base || range.start_4k_gpn() >= base + WALK_WINDOW_PAGES {
            assert_eq!(*kind, RangeWalkResult::Neither);
        }
    }
    assert_eq!(end, MemoryRange::MAX_ADDRESS);
    for page in 0..WALK_WINDOW_PAGES {
        let expected = match (left_mask & (1 << page) != 0, right_mask & (1 << page) != 0) {
            (false, false) => RangeWalkResult::Neither,
            (true, false) => RangeWalkResult::Left("left"),
            (false, true) => RangeWalkResult::Right("right"),
            (true, true) => RangeWalkResult::Both("left", "right"),
        };
        let probe = (base + page) * PAGE_4K + WALK_PROBE_OFFSET;
        let matches: Vec<_> = output
            .iter()
            .filter(|(range, _)| range.contains_addr(probe))
            .collect();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].1, expected);
    }
}

// Test: Align the final representable 4KB page inward to a 2MB boundary.
// Expected: No aligned subrange fits, so the result is empty without
// overflowing address arithmetic.
// IGNORED: Confirmed pre-existing overflow; production fixes are out of scope.
#[test]
#[ignore = "product bug: aligned_subrange overflows rounding up near MAX_ADDRESS"]
fn highest_address_inward_alignment_returns_empty() {
    let range = MemoryRange::new(MemoryRange::MAX_ADDRESS - PAGE_4K..MemoryRange::MAX_ADDRESS);
    assert_eq!(range.aligned_subrange(PAGE_2M), MemoryRange::EMPTY);
}

// Test: Construct checked byte, page, and usize ranges at valid and invalid
// boundaries.
// Expected: Valid aligned ranges round-trip across conversions, and unaligned
// or reversed endpoints return errors.
#[test]
fn checked_construction_and_conversions_validate_boundaries() {
    for raw in [
        0..0,
        TWO_PAGE_START..TWO_PAGE_END,
        MemoryRange::MAX_ADDRESS - PAGE_4K..MemoryRange::MAX_ADDRESS,
    ] {
        let range = MemoryRange::try_new(raw.clone()).unwrap();
        assert_eq!(core::ops::Range::<u64>::from(range), raw);
        assert_eq!(MemoryRange::try_from(raw).unwrap(), range);
        assert_eq!(
            MemoryRange::from_4k_gpn_range(range.start_4k_gpn()..range.end_4k_gpn()),
            range
        );
    }
    assert_eq!(
        MemoryRange::try_from(TWO_PAGE_START as usize..TWO_PAGE_END as usize).unwrap(),
        MemoryRange::new(TWO_PAGE_START..TWO_PAGE_END)
    );
    for (start, end) in [(1, PAGE_4K), (0, PAGE_4K + 1), (2 * PAGE_4K, PAGE_4K)] {
        assert!(MemoryRange::try_new(start..end).is_err());
        assert!(MemoryRange::try_from(start..end).is_err());
    }
    assert!(MemoryRange::try_from(1usize..PAGE_4K as usize).is_err());
}

// Test: Query byte membership, offsets, page counts, Display formatting, and
// edge/midpoint splits on a two-page range.
// Expected: Offsets and containment obey half-open byte semantics, counts and
// formatting match exact endpoints, and splits partition the range.
#[test]
fn byte_membership_counts_display_and_split_preserve_boundaries() {
    let range = MemoryRange::new(TWO_PAGE_START..TWO_PAGE_END);
    let mid = 2 * PAGE_4K;
    for (address, offset) in [
        (TWO_PAGE_START - 1, None),
        (TWO_PAGE_START, Some(0)),
        (TWO_PAGE_END - 1, Some(mid - 1)),
        (TWO_PAGE_END, None),
    ] {
        assert_eq!(range.offset_of(address), offset);
        assert_eq!(range.contains_addr(address), offset.is_some());
    }
    assert_eq!(range.len(), mid);
    assert_eq!((range.page_count_4k(), range.page_count_2m()), (2, 1));
    assert_eq!(format!("{range}"), "0x1000-0x3000");
    let first = MemoryRange::new(TWO_PAGE_START..mid);
    let second = MemoryRange::new(mid..TWO_PAGE_END);
    assert_eq!(range.split_at_offset(PAGE_4K), (first, second));
    assert_eq!(
        range.split_at_offset(0),
        (MemoryRange::new(TWO_PAGE_START..TWO_PAGE_START), range)
    );
    assert_eq!(
        range.split_at_offset(mid),
        (range, MemoryRange::new(TWO_PAGE_END..TWO_PAGE_END))
    );
}

// Test: Bound unaligned bytes outward, select aligned pages inward, and
// intersect contained, overlapping, touching, and disjoint ranges.
// Expected: Outward alignment encloses all input bytes, inward alignment never
// extends the input, and intersections contain exactly shared bytes.
#[test]
fn alignment_and_intersection_respect_containment() {
    assert_eq!(
        MemoryRange::bounding(0x1234..0x3456),
        MemoryRange::new(0x1000..0x4000)
    );
    assert_eq!(
        MemoryRange::bounding_aligned(0x1234..0x3456, PAGE_2M),
        MemoryRange::new(0..PAGE_2M)
    );
    let range = MemoryRange::new(0x1000..0x10000);
    assert_eq!(
        range.aligned_subrange(0x2000),
        MemoryRange::new(0x2000..0x10000)
    );
    assert_eq!(
        MemoryRange::new(0x1000..0x2000).aligned_subrange(0x4000),
        MemoryRange::EMPTY
    );
    for (other, expected, overlaps, contains) in [
        (0x2000..0x4000, 0x2000..0x4000, true, true),
        (0..0x2000, 0x1000..0x2000, true, false),
        (0x10000..0x11000, 0x10000..0x10000, false, false),
        (0x20000..0x21000, 0..0, false, false),
    ] {
        let other = MemoryRange::new(other);
        assert_eq!(range.intersection(&other), MemoryRange::new(expected));
        assert_eq!(range.overlaps(&other), overlaps);
        assert_eq!(range.contains(&other), contains);
    }
}

// Test: Walk every pair of four-page membership bitmaps at zero and near the
// final representable address, including empty entries and side tags.
// Expected: Nonempty output partitions the full address domain, classifies
// each page independently with side tags, and marks outside gaps Neither.
#[test]
fn tagged_range_walk_matches_independent_page_membership() {
    let high_base = MemoryRange::MAX_ADDRESS / PAGE_4K - WALK_WINDOW_PAGES;
    for base in [0, high_base] {
        for left_mask in 0u8..16 {
            for right_mask in 0u8..16 {
                let left = tagged_ranges_for_mask(base, left_mask, "left");
                let right = tagged_ranges_for_mask(base, right_mask, "right");
                let output: Vec<_> = walk_ranges(left, right).collect();
                assert_walk_partition(&output, base, left_mask, right_mask);
            }
        }
    }
}
