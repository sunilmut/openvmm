// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared definitions for the Hyper-V adapter stress test
//! (`tests/stress.rs`), the DLL reload test (`tests/reload.rs`), and their
//! mock `openvmm.exe` (`mock_openvmm`).

use std::time::Duration;

/// When set to any value, `mock_openvmm` injects response delays, RPC errors,
/// hung responses, guest-initiated halts, and process crashes.
pub const FAULTS_ENV: &str = "OPENVMM_HYPERV_MOCK_FAULTS";

/// Exit code of a `mock_openvmm` process that crashes on purpose.
pub const CRASH_EXIT_CODE: i32 = 0x5157;

/// Small xorshift64* pseudo-random generator. Not cryptographically secure.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    /// Creates a generator from `seed`.
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    /// Returns the next pseudo-random value.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Returns a value in `0..n`. `n` must be nonzero.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    /// Returns `true` with probability `num / den`.
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    /// Returns a duration in `lo..hi` milliseconds. `hi` must exceed `lo`.
    pub fn millis(&mut self, lo: u64, hi: u64) -> Duration {
        Duration::from_millis(lo + self.below(hi - lo))
    }
}
