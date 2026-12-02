// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Inspectable types for implementing performance counters.

#![forbid(unsafe_code)]

use inspect::Inspect;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

/// A simple 64-bit counter.
#[derive(Debug, Default, Clone)]
pub struct Counter(u64);

impl Counter {
    /// Returns an empty counter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Increments the counter by one.
    pub fn increment(&mut self) {
        self.add(1);
    }

    /// Adds `n` to the counter, wrapping on overflow.
    pub fn add(&mut self, n: u64) {
        self.0 = self.0.wrapping_add(n);
    }

    /// Gets the current counter value.
    pub fn get(&self) -> u64 {
        self.0
    }
}

impl Inspect for Counter {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.with_counter_format().value(self.0)
    }
}

/// A 64-bit counter that can be concurrently accessed by multiple threads.
///
/// Prefer [`Counter`] for counters that are not accessed concurrently.
#[derive(Debug, Default)]
pub struct SharedCounter(AtomicU64);

impl SharedCounter {
    /// Returns an empty counter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Increments the counter by one.
    pub fn increment(&self) {
        self.add(1);
    }

    /// Adds `n` to the counter, wrapping on overflow.
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    /// Gets the current counter value.
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

impl Inspect for SharedCounter {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.with_counter_format()
            .value(self.0.load(Ordering::Relaxed))
    }
}

/// A power-of-two histogram with `N` buckets.
#[derive(Clone, Debug)]
pub struct Histogram<const N: usize>([u64; N]);

impl<const N: usize> Default for Histogram<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Histogram<N> {
    /// Returns an empty histogram.
    pub fn new() -> Self {
        assert!(N > 2);
        assert!(N < BUCKETS.len());
        Self([0; N])
    }

    /// Adds a sample to the histogram.
    pub fn add_sample(&mut self, n: impl Into<u64>) {
        self.0[(n.into().bit_width() as usize).min(N - 1)] += 1;
    }
}

static BUCKETS: &[&str] = &[
    "0",
    "1",
    "2-3",
    "4-7",
    "8-15",
    "16-31",
    "32-63",
    "64-127",
    "128-255",
    "256-511",
    "512-1023",
    "1024-2047",
    "2048-4095",
    "4096-8191",
    "8192-16383",
    "16384-32767",
    "32768-65535",
];

static WIDTH: &[usize] = &[1, 1, 1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4, 4, 5, 5];

impl<const N: usize> Inspect for Histogram<N> {
    fn inspect(&self, req: inspect::Request<'_>) {
        let mut resp = req.respond();
        for (i, &n) in self.0[..N - 1].iter().enumerate() {
            resp.counter(BUCKETS[i], n);
        }
        resp.counter(&BUCKETS[N - 1][..WIDTH[N - 1] + 1], self.0[N - 1]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    // Test: Increment ordinary/shared counters through u64 overflow and clone an ordinary counter before mutation.
    // Expected: Both counter types wrap identically, while ordinary clones retain independent values.
    #[test]
    fn counters_wrap_and_owned_clones_are_independent() {
        let mut counter = Counter::new();
        let shared = SharedCounter::new();
        assert_eq!((counter.get(), shared.get()), (0, 0));
        counter.add(u64::MAX);
        shared.add(u64::MAX);
        let snapshot = counter.clone();
        counter.increment();
        shared.increment();
        assert_eq!((counter.get(), shared.get()), (0, 0));
        assert_eq!(snapshot.get(), u64::MAX);
        counter.add(17);
        shared.add(17);
        assert_eq!((counter.get(), shared.get()), (17, 17));
    }

    // Test: Concurrently increment and add weighted values through one shared counter.
    // Expected: Joining every worker yields the exact modular total without lost updates.
    #[test]
    fn shared_counter_retains_every_concurrent_update() {
        let counter = SharedCounter::default();
        counter.add(u64::MAX - 99);
        std::thread::scope(|scope| {
            for weight in 1..=4 {
                let counter = &counter;
                scope.spawn(move || {
                    for _ in 0..1000 {
                        counter.increment();
                        counter.add(weight);
                    }
                });
            }
        });
        assert_eq!(counter.get(), 13_900);
    }

    // Test: Sample both edges of every nonzero power-of-two bucket and overflow the final bucket, then mutate a clone.
    // Expected: Each finite bucket gets two samples, the last saturating bucket receives all larger values, and cloning preserves independent counts.
    #[test]
    fn histogram_boundaries_and_clone_preserve_sample_counts() {
        let mut histogram = Histogram::<16>::default();
        histogram.add_sample(0u64);
        for bucket in 1..15 {
            histogram.add_sample(1u64 << (bucket - 1));
            histogram.add_sample((1u64 << bucket) - 1);
        }
        for sample in [1u64 << 14, (1u64 << 15) - 1, 1u64 << 63, u64::MAX] {
            histogram.add_sample(sample);
        }
        assert_eq!(histogram.0[0], 1);
        assert_eq!(&histogram.0[1..15], &[2; 14]);
        assert_eq!(histogram.0[15], 4);
        let mut clone = histogram.clone();
        clone.add_sample(0u64);
        assert_eq!(clone.0[0], 2);
        assert_eq!(histogram.0[0], 1);
        assert_eq!(&clone.0[1..], &histogram.0[1..]);
        assert!(std::panic::catch_unwind(Histogram::<2>::new).is_err());
        assert!(std::panic::catch_unwind(Histogram::<17>::new).is_err());
    }

    // Test: Sample a six-bucket histogram including both u64 extremes.
    // Expected: The literal bucket counts distinguish zero, powers of two,
    //       and values accumulated in the final unbounded bucket.
    #[test]
    fn histogram_bit_width_buckets() {
        let mut histogram = Histogram::<6>::new();
        for sample in [0, 1, 2, 3, 7, 8, 1 << 63, u64::MAX] {
            histogram.add_sample(sample);
        }
        assert_eq!(histogram.0, [1, 1, 2, 1, 1, 2]);
    }

    fn assert_histogram(histogram: &impl Inspect, expected: &[(&str, u64)]) {
        let inspect::Node::Dir(entries) = inspect::inspect("", histogram).results() else {
            panic!("histogram must inspect as a directory");
        };
        let actual: Vec<_> = entries
            .into_iter()
            .map(|entry| (entry.name, entry.node))
            .collect();
        let expected: Vec<_> = expected
            .iter()
            .map(|&(name, count)| {
                (
                    name.to_owned(),
                    inspect::Node::Value(inspect::Value::counter(count)),
                )
            })
            .collect();
        assert_eq!(actual, expected);
    }

    // Test: Inspect a counter before and after overflow, cloning and replacement.
    // Expected: Snapshots retain unsigned counter values; changing or replacing
    //       one counter cannot alter the independent clone or earlier snapshot.
    #[test]
    fn counter_inspection_preserves_values_format_and_independence() {
        let mut counter = Counter::default();
        assert_eq!(
            inspect::inspect("", &counter).results(),
            inspect::Node::Value(inspect::Value::counter(0u64))
        );
        counter.add(u64::MAX);
        let snapshot = inspect::inspect("", &counter).results();
        let clone = counter.clone();
        assert_eq!(
            snapshot,
            inspect::Node::Value(inspect::Value::counter(u64::MAX))
        );
        counter.increment();
        assert_eq!(
            inspect::inspect("", &counter).results(),
            inspect::Node::Value(inspect::Value::counter(0u64))
        );
        counter.add(23);
        assert_eq!(
            inspect::inspect("", &counter).results(),
            inspect::Node::Value(inspect::Value::counter(23u64))
        );
        counter = Counter::new();
        assert_eq!(
            inspect::inspect("", &counter).results(),
            inspect::Node::Value(inspect::Value::counter(0u64))
        );
        assert_eq!(
            inspect::inspect("", &clone).results(),
            inspect::Node::Value(inspect::Value::counter(u64::MAX))
        );
        assert_eq!(
            snapshot,
            inspect::Node::Value(inspect::Value::counter(u64::MAX))
        );
    }

    // Test: Inspect shared updates at a barrier-delimited pause and after join.
    // Expected: Inspection sees exact modular totals at both phases, retains
    //       a stable snapshot and leaves a separately constructed counter empty.
    #[test]
    fn shared_counter_inspection_observes_completed_update_phases() {
        let counter = SharedCounter::new();
        assert_eq!(
            inspect::inspect("", &counter).results(),
            inspect::Node::Value(inspect::Value::counter(0u64))
        );
        counter.add(u64::MAX - 4);
        let barrier = std::sync::Barrier::new(3);
        let (paused, fresh) = std::thread::scope(|scope| {
            for (first, second) in [(3, 10), (7, 20)] {
                let counter = &counter;
                let barrier = &barrier;
                scope.spawn(move || {
                    counter.add(first);
                    barrier.wait();
                    barrier.wait();
                    counter.add(second);
                });
            }
            barrier.wait();
            let paused = inspect::inspect("", &counter).results();
            let fresh = inspect::inspect("", &SharedCounter::default()).results();
            barrier.wait();
            (paused, fresh)
        });
        assert_eq!(
            inspect::inspect("", &counter).results(),
            inspect::Node::Value(inspect::Value::counter(35u64))
        );
        assert_eq!(fresh, inspect::Node::Value(inspect::Value::counter(0u64)));
        assert_eq!(paused, inspect::Node::Value(inspect::Value::counter(5u64)));
    }

    // Test: Inspect the smallest histogram through sampling, clone mutation
    //       and replacement with an empty histogram.
    // Expected: Exact labels and counter counts include an unbounded 2- bucket;
    //       replacing the original clears only its samples, not the clone's.
    #[test]
    fn smallest_histogram_inspection_preserves_clone_and_fresh_state() {
        let empty = [("0", 0), ("1", 0), ("2-", 0)];
        let mut histogram = Histogram::<3>::new();
        assert_histogram(&histogram, &empty);
        for sample in [0u64, 1, 1, 2, 3, 4, u64::MAX] {
            histogram.add_sample(sample);
        }
        assert_histogram(&histogram, &[("0", 1), ("1", 2), ("2-", 4)]);
        let mut clone = histogram.clone();
        clone.add_sample(0u8);
        clone.add_sample(1u16);
        clone.add_sample(2u32);
        assert_histogram(&clone, &[("0", 2), ("1", 3), ("2-", 5)]);
        assert_histogram(&histogram, &[("0", 1), ("1", 2), ("2-", 4)]);
        histogram = Histogram::default();
        assert_histogram(&histogram, &empty);
        assert_histogram(&clone, &[("0", 2), ("1", 3), ("2-", 5)]);
    }

    // Test: Inspect both finite edges and large samples in the largest histogram.
    // Expected: Every literal power-of-two label has its exact sample count;
    //       the final 16384- bucket includes all larger u64 values.
    #[test]
    fn largest_histogram_inspection_labels_edges_and_unbounded_tail() {
        let mut histogram = Histogram::<16>::new();
        for sample in [
            0,
            1,
            2,
            3,
            4,
            7,
            8,
            15,
            16,
            31,
            32,
            63,
            64,
            127,
            128,
            255,
            256,
            511,
            512,
            1023,
            1024,
            2047,
            2048,
            4095,
            4096,
            8191,
            8192,
            16383,
            16384,
            32767,
            32768,
            65535,
            65536,
            1 << 63,
            u64::MAX,
        ] {
            histogram.add_sample(sample);
        }
        assert_histogram(
            &histogram,
            &[
                ("0", 1),
                ("1", 1),
                ("2-3", 2),
                ("4-7", 2),
                ("8-15", 2),
                ("16-31", 2),
                ("32-63", 2),
                ("64-127", 2),
                ("128-255", 2),
                ("256-511", 2),
                ("512-1023", 2),
                ("1024-2047", 2),
                ("2048-4095", 2),
                ("4096-8191", 2),
                ("8192-16383", 2),
                ("16384-", 7),
            ],
        );
    }

    // Test: Inspect the final bucket at every intermediate supported size.
    // Expected: Literal labels across decimal-width transitions distinguish
    //       the finite predecessor, saturated tail and untouched zero bucket.
    #[test]
    fn histogram_inspection_tail_labels_for_intermediate_sizes() {
        fn check<const N: usize>(previous: &str, tail: &str, start: u64) {
            let mut histogram = Histogram::<N>::new();
            for sample in [start - 1, start, u64::MAX] {
                histogram.add_sample(sample);
            }
            for (path, count) in [("0", 0u64), (previous, 1), (tail, 2)] {
                assert_eq!(
                    inspect::inspect(path, &histogram).results(),
                    inspect::Node::Value(inspect::Value::counter(count)),
                    "histogram size {N}, path {path}"
                );
            }
        }

        check::<4>("2-3", "4-", 4);
        check::<5>("4-7", "8-", 8);
        check::<6>("8-15", "16-", 16);
        check::<7>("16-31", "32-", 32);
        check::<8>("32-63", "64-", 64);
        check::<9>("64-127", "128-", 128);
        check::<10>("128-255", "256-", 256);
        check::<11>("256-511", "512-", 512);
        check::<12>("512-1023", "1024-", 1024);
        check::<13>("1024-2047", "2048-", 2048);
        check::<14>("2048-4095", "4096-", 4096);
        check::<15>("4096-8191", "8192-", 8192);
    }
}
