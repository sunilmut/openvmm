// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::HeapProfiler;
use std::hint::black_box;
use std::path::Path;
use test_with_tracing::test;

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

const DHAT_OUTPUT_FILE: &str = "dhat-heap.json";
const FIRST_ALLOC_SIZE: usize = 1_048_583;
const SECOND_ALLOC_SIZE: usize = 8191;
const FRESH_ALLOC_SIZE: usize = 16_381;
const FIRST_FILL_BYTE: u8 = 0x59;
const SECOND_FILL_BYTE: u8 = 0xa3;
const FRESH_FILL_BYTE: u8 = 0x47;

struct ProfileFileCleanup(&'static str);

impl ProfileFileCleanup {
    fn new(path: &'static str) -> Self {
        assert!(
            !Path::new(path).exists(),
            "refusing to overwrite an existing profile"
        );
        Self(path)
    }
}

impl Drop for ProfileFileCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

fn capture_total_bytes(capture: &[u8]) -> u64 {
    let profile: serde_json::Value = serde_json::from_slice(capture).unwrap();
    assert_eq!(profile["mode"], "rust-heap");
    assert_eq!(profile["pid"].as_u64(), Some(u64::from(std::process::id())));
    profile["pps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|point| point["tb"].as_u64().unwrap())
        .sum()
}

// Test: Repeatedly capture sessions with allocations spanning a restart.
// Expected: Each capture is valid heap-profile JSON containing its own
//       allocations, not earlier totals; dropping permits a fresh session.
#[test]
fn captures_reset_allocation_totals_and_release_the_profiler() {
    let _cleanup = ProfileFileCleanup::new(DHAT_OUTPUT_FILE);
    let mut profiler = HeapProfiler::new();
    let first = black_box(vec![FIRST_FILL_BYTE; FIRST_ALLOC_SIZE]);
    let first_capture = profiler.capture_and_restart();
    let second = black_box(vec![SECOND_FILL_BYTE; SECOND_ALLOC_SIZE]);
    assert_eq!(first[0], FIRST_FILL_BYTE);
    drop(first);
    let second_capture = profiler.capture_and_restart();
    assert_eq!(second[SECOND_ALLOC_SIZE - 1], SECOND_FILL_BYTE);
    drop(second);
    drop(profiler);

    assert!(capture_total_bytes(&first_capture) >= FIRST_ALLOC_SIZE as u64);
    let second_total = capture_total_bytes(&second_capture);
    assert!(second_total >= SECOND_ALLOC_SIZE as u64);
    assert!(
        second_total < FIRST_ALLOC_SIZE as u64,
        "previous session totals survived"
    );

    let mut fresh = HeapProfiler::new();
    let allocation = black_box(vec![FRESH_FILL_BYTE; FRESH_ALLOC_SIZE]);
    let capture = fresh.capture_and_restart();
    assert_eq!(allocation[FRESH_ALLOC_SIZE - 1], FRESH_FILL_BYTE);
    assert!(capture_total_bytes(&capture) >= FRESH_ALLOC_SIZE as u64);
}
