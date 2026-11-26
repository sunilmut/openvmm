// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Public numeric parser and bounded VP-list expansion regressions.

use test_with_tracing::test;
use vmm_cli::BracketRangeList;
use vmm_cli::MemorySize;

const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
const TIB: u64 = 1 << 40;
const BINARY_SIZE_BOUNDARIES: [(&str, u64, u64); 4] = [
    ("K", u64::MAX / KIB, (u64::MAX / KIB) * KIB),
    ("M", u64::MAX / MIB, (u64::MAX / MIB) * MIB),
    ("G", u64::MAX / GIB, (u64::MAX / GIB) * GIB),
    ("T", u64::MAX / TIB, (u64::MAX / TIB) * TIB),
];
const INVALID_MEMORY_SIZES: [&str; 6] = ["18446744073709551616", "B", "KB", "1KBx", "１２K", "éG"];
const OUT_OF_BOUND_U32_RANGES: [&str; 2] = ["[4294967295]", "[4294967294-4294967295]"];
const INVALID_BRACKET_RANGES: [&str; 3] = ["[4294967296]", "[1-0]", "[0-4294967296]"];

// Test: Parse the largest representable value and the first overflowing value
//       for every binary-size suffix, with and without the byte marker.
// Expected: Exact byte counts are retained; multiplication never wraps or
//       saturates, and malformed/non-ASCII numeric input is rejected.
#[test]
fn memory_size_overflow_boundaries() {
    assert_eq!(
        u64::MAX.to_string().parse::<MemorySize>().unwrap(),
        MemorySize(u64::MAX)
    );
    for (suffix, maximum, expected) in BINARY_SIZE_BOUNDARIES {
        for bytes_marker in ["", "B"] {
            let accepted = format!("{maximum}{suffix}{bytes_marker}");
            assert_eq!(
                accepted.parse::<MemorySize>().unwrap(),
                MemorySize(expected),
                "{accepted}"
            );
            let overflowing = format!("{}{suffix}{bytes_marker}", maximum + 1);
            assert!(overflowing.parse::<MemorySize>().is_err(), "{overflowing}");
        }
    }
    for invalid in INVALID_MEMORY_SIZES {
        assert!(invalid.parse::<MemorySize>().is_err(), "{invalid}");
    }
}

// Test: Expand parsed VP ranges at the strict bound and combined-length limit.
// Expected: Range order and repeated values are preserved when the result fits;
//       an excessive combined count or any out-of-bound endpoint is rejected.
#[test]
fn range_expansion_checks_combined_count_and_endpoints() {
    let ordered: BracketRangeList = "[3, 1-2, 1]".parse().unwrap();
    assert_eq!(ordered.expand_below(4).unwrap(), [3, 1, 2, 1]);
    let excess: BracketRangeList = "[0-1,0-1]".parse().unwrap();
    assert!(excess.expand_below(2).is_err());
    let edge: BracketRangeList = format!("[{}]", u32::MAX - 1).parse().unwrap();
    assert_eq!(edge.expand_below(u32::MAX).unwrap(), [u32::MAX - 1]);
    for value in OUT_OF_BOUND_U32_RANGES {
        let list: BracketRangeList = value.parse().unwrap();
        assert!(list.expand_below(u32::MAX).is_err());
    }
    for invalid in INVALID_BRACKET_RANGES {
        assert!(invalid.parse::<BracketRangeList>().is_err(), "{invalid}");
    }
}
