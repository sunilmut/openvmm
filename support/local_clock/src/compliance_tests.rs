// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use std::fmt::Write;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;
use test_with_tracing::test;

#[cfg(target_os = "linux")]
const MAX_SIGNED_MILLIS_U64: u64 = i64::MAX as u64;
#[cfg(target_os = "linux")]
const MIN_SIGNED_MILLIS_ABS: u64 = i64::MIN.unsigned_abs();
#[cfg(target_os = "linux")]
const BEYOND_MIN_MILLIS_ABS: u64 = MIN_SIGNED_MILLIS_ABS + 1;
const SUBMILLI_MAX_NANOS: u64 = 999_999;

// Test: Convert MIN+1 and MAX milliseconds on Linux, whose native SystemTime
//       range contains these instants.
// Expected: Results equal independently specified pre/post-epoch durations.
#[cfg(target_os = "linux")]
#[test]
fn signed_limit_milliseconds_to_system_time() {
    let min_plus_one = UNIX_EPOCH
        .checked_sub(Duration::from_millis(MAX_SIGNED_MILLIS_U64))
        .expect("Linux SystemTime contains this instant");
    assert_eq!(
        SystemTime::from(LocalClockTime::from_millis_since_unix_epoch(i64::MIN + 1)),
        min_plus_one
    );
    let max_time = UNIX_EPOCH
        .checked_add(Duration::from_millis(MAX_SIGNED_MILLIS_U64))
        .expect("Linux SystemTime contains this instant");
    assert_eq!(
        SystemTime::from(LocalClockTime::from_millis_since_unix_epoch(i64::MAX)),
        max_time
    );
}

// Test: Convert Linux SystemTime instants at MIN+1 and MAX signed limits.
// Expected: MIN+1 and MAX survive; submillisecond fractions truncate before
//           range checks.
#[cfg(target_os = "linux")]
#[test]
fn signed_limit_milliseconds_from_system_time() {
    let sub = Duration::from_nanos(SUBMILLI_MAX_NANOS);
    let max_dur = Duration::from_millis(MAX_SIGNED_MILLIS_U64);
    for duration in [max_dur, max_dur + sub] {
        let negative = UNIX_EPOCH
            .checked_sub(duration)
            .expect("Linux SystemTime contains this instant");
        assert_eq!(
            LocalClockTime::from(negative).as_millis_since_unix_epoch(),
            i64::MIN + 1
        );
        let positive = UNIX_EPOCH
            .checked_add(duration)
            .expect("Linux SystemTime contains this instant");
        assert_eq!(
            LocalClockTime::from(positive).as_millis_since_unix_epoch(),
            i64::MAX
        );
    }
}

// IGNORED: `From<SystemTime>` narrows `as_millis()` to `i64` before negating
//          and `From<LocalClockTime>` negates `i64::MIN` before casting to u64.
//
// Test: Round-trip i64::MIN milliseconds with Linux SystemTime.
// Expected: Both conversion directions preserve i64::MIN without overflowing.
#[cfg(target_os = "linux")]
#[ignore = "product bug: SystemTime conversion overflows on i64::MIN"]
#[test]
fn minimum_i64_milliseconds_system_time_round_trip() {
    let min_time = UNIX_EPOCH
        .checked_sub(Duration::from_millis(MIN_SIGNED_MILLIS_ABS))
        .expect("Linux SystemTime contains this instant");
    assert_eq!(
        SystemTime::from(LocalClockTime::from_millis_since_unix_epoch(i64::MIN)),
        min_time
    );
    assert_eq!(
        LocalClockTime::from(min_time).as_millis_since_unix_epoch(),
        i64::MIN
    );
}

// Test: Convert Linux SystemTime values beyond each signed millisecond limit.
// Expected: Both remain rejected by a panic rather than wrapping or saturating.
#[cfg(target_os = "linux")]
#[test]
fn system_time_outside_signed_milliseconds_remains_rejected() {
    let before = UNIX_EPOCH
        .checked_sub(Duration::from_millis(BEYOND_MIN_MILLIS_ABS))
        .expect("Linux SystemTime contains this instant");
    let after = UNIX_EPOCH
        .checked_add(Duration::from_millis(MIN_SIGNED_MILLIS_ABS))
        .expect("Linux SystemTime contains this instant");
    for system in [before, after] {
        assert!(std::panic::catch_unwind(|| LocalClockTime::from(system)).is_err());
    }
}

// Test: Convert epoch, ordinary negative times, and sub-ms fractions.
// Expected: Each fraction truncates toward zero; exact negative millis retain
//           their independent pre-epoch duration, not only a roundtrip.
#[test]
fn system_time_precision_truncates_toward_zero() {
    assert_eq!(
        LocalClockTime::from(UNIX_EPOCH).as_millis_since_unix_epoch(),
        0
    );
    assert_eq!(
        SystemTime::from(LocalClockTime::from_millis_since_unix_epoch(-1250)),
        UNIX_EPOCH - Duration::from_millis(1250)
    );
    for (nanos, negative, positive) in [
        (SUBMILLI_MAX_NANOS, 0, 0),
        (1_000_001, -1, 1),
        (1_999_999, -1, 1),
        (2_000_000, -2, 2),
    ] {
        let duration = Duration::from_nanos(nanos);
        assert_eq!(
            LocalClockTime::from(UNIX_EPOCH - duration).as_millis_since_unix_epoch(),
            negative
        );
        assert_eq!(
            LocalClockTime::from(UNIX_EPOCH + duration).as_millis_since_unix_epoch(),
            positive
        );
    }
}

// Test: Perform signed time and delta addition at representable boundaries.
// Expected: Results preserve sign and boundary values without overflow.
#[test]
fn signed_addition_preserves_representable_boundary_results() {
    for (time, delta, expected) in [
        (i64::MIN, 1, i64::MIN + 1),
        (i64::MAX, -1, i64::MAX - 1),
        (-5, 8, 3),
        (5, -8, -3),
    ] {
        assert_eq!(
            (LocalClockTime::from_millis_since_unix_epoch(time)
                + LocalClockDelta::from_millis(delta))
            .as_millis_since_unix_epoch(),
            expected
        );
        assert_eq!(
            (LocalClockDelta::from_millis(time) + LocalClockDelta::from_millis(delta)).as_millis(),
            expected
        );
    }
}

// Test: Perform signed time and delta subtraction at representable boundaries.
// Expected: Time-delta, delta-delta, and time-time differences preserve sign
//           and reach i64::MIN/i64::MAX cleanly.
#[test]
fn signed_subtraction_preserves_representable_boundary_results() {
    for (time, delta, expected) in [
        (i64::MIN + 1, 1, i64::MIN),
        (i64::MAX - 1, -1, i64::MAX),
        (-5, -8, 3),
        (5, 8, -3),
    ] {
        assert_eq!(
            (LocalClockTime::from_millis_since_unix_epoch(time)
                - LocalClockDelta::from_millis(delta))
            .as_millis_since_unix_epoch(),
            expected
        );
        assert_eq!(
            (LocalClockDelta::from_millis(time) - LocalClockDelta::from_millis(delta)).as_millis(),
            expected
        );
        assert_eq!(
            (LocalClockTime::from_millis_since_unix_epoch(time)
                - LocalClockTime::from_millis_since_unix_epoch(delta))
            .as_millis(),
            expected
        );
    }
}

// Test: Tick a reprogrammed mock backwards with fractional and zero durations.
// Expected: Each operation truncates independently; old and new accessors
//           observe the latest set time and the same signed result.
#[test]
fn mock_backwards_ticks_truncate_each_duration_after_reprogramming() {
    let mut clock = MockLocalClock::new();
    let accessor = clock.accessor();
    clock.set_time(LocalClockTime::from_millis_since_unix_epoch(1));
    accessor.tick_backwards(Duration::from_nanos(SUBMILLI_MAX_NANOS));
    accessor.tick_backwards(Duration::from_nanos(SUBMILLI_MAX_NANOS));
    accessor.tick(Duration::ZERO);
    assert_eq!(clock.get_time().as_millis_since_unix_epoch(), 1);
    accessor.tick_backwards(Duration::from_nanos(1_999_999));
    assert_eq!(clock.get_time().as_millis_since_unix_epoch(), 0);
    clock.set_time(LocalClockTime::from_millis_since_unix_epoch(-2));
    let later_accessor = clock.accessor();
    later_accessor.tick_backwards(Duration::from_millis(3));
    assert_eq!(accessor.get_time().as_millis_since_unix_epoch(), -5);
    assert_eq!(clock.get_time().as_millis_since_unix_epoch(), -5);
}

// Test: Convert positive and negative fractional Jiff signed durations.
// Expected: Milliseconds truncate toward zero and conversion back produces
//           the independently specified whole-millisecond nanosecond value.
#[cfg(feature = "jiff_exts")]
#[test]
fn jiff_signed_duration_fractions_truncate_toward_zero() {
    for (nanos, millis, whole_nanos) in [
        (-1_999_999, -1, -1_000_000),
        (-999_999, 0, 0),
        (0, 0, 0),
        (999_999, 0, 0),
        (1_999_999, 1, 1_000_000),
    ] {
        let delta = LocalClockDelta::from(jiff::SignedDuration::from_nanos(nanos));
        assert_eq!(delta.as_millis(), millis);
        assert_eq!(jiff::SignedDuration::from(delta).as_nanos(), whole_nanos);
    }
}

// Test: Format signed deltas including the asymmetric minimum magnitude.
// Expected: Literal durations retain sign, millisecond precision and magnitude.
#[test]
fn delta_debug_preserves_signed_millisecond_magnitudes() {
    for (millis, expected) in [
        (i64::MIN, "-9223372036854775.808s"),
        (-1001, "-1.001s"),
        (0, "0ns"),
        (1001, "1.001s"),
        (i64::MAX, "9223372036854775.807s"),
    ] {
        assert_eq!(
            format!("{:?}", LocalClockDelta::from_millis(millis)),
            expected
        );
    }
}

// Test: Format clock times with and without the optional Jiff integration.
// Expected: Jiff prints UTC instants or OverflowError; the fallback prints
//           independently specified signed epoch-relative durations.
#[test]
fn clock_time_debug_obeys_selected_feature_representation() {
    #[cfg(feature = "jiff_exts")]
    let cases = [
        (i64::MIN, "OverflowError"),
        (-1001, "1969-12-31T23:59:58.999Z"),
        (0, "1970-01-01T00:00:00Z"),
        (1001, "1970-01-01T00:00:01.001Z"),
        (i64::MAX, "OverflowError"),
    ];
    #[cfg(not(feature = "jiff_exts"))]
    let cases = [
        (i64::MIN, "-9223372036854775.808s"),
        (-1001, "-1.001s"),
        (0, "0ns"),
        (1001, "1.001s"),
        (i64::MAX, "9223372036854775.807s"),
    ];
    for (millis, expected) in cases {
        assert_eq!(
            format!("{:?}", LocalClockTime::from_millis_since_unix_epoch(millis)),
            expected
        );
    }
}

struct RejectWrites;

impl Write for RejectWrites {
    fn write_str(&mut self, _: &str) -> std::fmt::Result {
        Err(std::fmt::Error)
    }
}

// Test: Send signed duration, timestamp and out-of-range Debug output to a
//       writer that rejects writes without touching any external resource.
// Expected: Every formatting path propagates the writer's error.
#[test]
fn debug_formatting_propagates_writer_errors() {
    assert!(write!(RejectWrites, "{:?}", LocalClockDelta::from_millis(-1001)).is_err());
    for millis in [0, i64::MIN] {
        assert!(
            write!(
                RejectWrites,
                "{:?}",
                LocalClockTime::from_millis_since_unix_epoch(millis)
            )
            .is_err()
        );
    }
}

// Test: Reprogram and tick a mock through the public InspectableLocalClock
//       trait object, without querying Inspect state.
// Expected: Dynamic clock calls and the retained accessor share one time.
#[cfg(feature = "inspect")]
#[test]
fn inspectable_clock_adapter_preserves_public_clock_behavior() {
    let clock = MockLocalClock::new();
    let accessor = clock.accessor();
    let mut clock: Box<dyn InspectableLocalClock> = Box::new(clock);
    clock.set_time(LocalClockTime::from_millis_since_unix_epoch(-20));
    accessor.tick(Duration::from_millis(3));
    assert_eq!(clock.get_time().as_millis_since_unix_epoch(), -17);
    assert_eq!(accessor.get_time().as_millis_since_unix_epoch(), -17);
}
