// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::EVENTS_PER_PERIOD;
use super::RateLimiter;
use super::disable_rate_limiting;
use parking_lot::Mutex;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use test_with_tracing::test;
use tracing::Level;
use tracing::Subscriber;
use tracing::field::Visit;
use tracing::span;

const LONG_PERIOD_MS: u32 = 60_000;
const EXTENDED_PERIOD_MS: u32 = 120_000;
const EXPIRED_ELAPSED_SECS: u64 = 61;
const CUSTOM_LIMIT: u32 = 2;
const EXPANDED_LIMIT: u32 = 3;
const EXTRA_ATTEMPTS: u64 = 2;
const VALUE_FIELD: &str = "value";
const DROPPED_FIELD: &str = "dropped_ratelimited";

static TEST_SERIAL: Mutex<()> = Mutex::new(());

struct RestoreRateLimiting;

impl Drop for RestoreRateLimiting {
    fn drop(&mut self) {
        disable_rate_limiting(false);
    }
}

fn rewind_period_start(limiter: &RateLimiter, elapsed_secs: u64) {
    limiter.state.lock().start = Some(
        Instant::now()
            .checked_sub(Duration::from_secs(elapsed_secs))
            .expect("representable expired period"),
    );
}

// Test: Consume the default quota and submit further events in the same period.
// Expected: Ten events are admitted, the tenth reports zero prior drops, and
//           subsequent events are suppressed.
#[test]
fn default_quota_reports_the_last_admitted_event() {
    let _serial = TEST_SERIAL.lock();
    let limiter = RateLimiter::new_default();
    for _ in 0..EVENTS_PER_PERIOD - 1 {
        assert!(matches!(limiter.event(), Ok(None)));
    }
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
    assert!(limiter.event().is_err());
}

// Test: Suppress three events, expire the period without sleeping, and consume
//       the next period's quota.
// Expected: The first resumed event reports three drops once, and the next
//           quota boundary reports zero new drops.
#[test]
fn expired_period_reports_missed_events_exactly_once() {
    let _serial = TEST_SERIAL.lock();
    let limiter = RateLimiter::new(LONG_PERIOD_MS, CUSTOM_LIMIT);
    assert!(matches!(limiter.event(), Ok(None)));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    for _ in 0..3 {
        assert!(limiter.event().is_err());
    }
    rewind_period_start(&limiter, EXPIRED_ELAPSED_SECS);
    assert!(matches!(limiter.event(), Ok(Some(3))));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
}

// Test: Resubmit unchanged settings while exhausted, then independently change
//       quota and period.
// Expected: Unchanged settings keep suppressing; a real change starts a fresh
//           budget with no stale missed-event report.
#[test]
fn reconfiguration_resets_only_when_parameters_change() {
    let _serial = TEST_SERIAL.lock();
    let limiter = RateLimiter::new(LONG_PERIOD_MS, CUSTOM_LIMIT);
    assert!(matches!(limiter.event(), Ok(None)));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
    assert!(
        limiter
            .event_with_config(Some(LONG_PERIOD_MS), Some(CUSTOM_LIMIT))
            .is_err()
    );
    assert!(matches!(
        limiter.event_with_config(None, Some(EXPANDED_LIMIT)),
        Ok(None)
    ));
    assert!(matches!(limiter.event(), Ok(None)));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
    assert!(matches!(
        limiter.event_with_config(Some(EXTENDED_PERIOD_MS), None),
        Ok(None)
    ));
    assert!(matches!(limiter.event(), Ok(None)));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
}

// Test: Submit an event while limiter state is locked, release it, and check a
//       zero quota.
// Expected: Contention suppresses without blocking or spending budget, and a
//           zero quota admits no events.
#[test]
fn contention_and_zero_quota_never_grant_extra_budget() {
    let _serial = TEST_SERIAL.lock();
    let limiter = RateLimiter::new(LONG_PERIOD_MS, CUSTOM_LIMIT);
    let held = limiter.state.lock();
    assert!(limiter.event().is_err());
    drop(held);
    assert!(matches!(limiter.event(), Ok(None)));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
    let zero = RateLimiter::new(LONG_PERIOD_MS, 0);
    assert!(zero.event().is_err());
    assert!(zero.event().is_err());
}

// Test: Bypass an exhausted and contended limiter, then reenable it after a
//       reconfiguration request during bypass.
// Expected: Bypass admits events without spending or reconfiguring state;
//           reenabling restores the exhausted budget and reports only the two
//           suppressed events after period expiry.
#[test]
fn global_bypass_does_not_spend_or_reconfigure_budget() {
    let _serial = TEST_SERIAL.lock();
    let _restore = RestoreRateLimiting;
    let limiter = RateLimiter::new(LONG_PERIOD_MS, 1);
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
    disable_rate_limiting(true);
    let held = limiter.state.lock();
    for _ in 0..3 {
        assert!(matches!(
            limiter.event_with_config(Some(EXTENDED_PERIOD_MS), Some(4)),
            Ok(None)
        ));
    }
    drop(held);
    disable_rate_limiting(false);
    assert!(limiter.event().is_err());
    rewind_period_start(&limiter, EXPIRED_ELAPSED_SECS);
    assert!(matches!(limiter.event(), Ok(Some(2))));
    assert!(limiter.event().is_err());
}

#[derive(Debug, PartialEq)]
struct RecordedEvent {
    level: Level,
    fields: BTreeMap<String, String>,
}

impl Visit for RecordedEvent {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

struct Recorder(Arc<Mutex<Vec<RecordedEvent>>>);

impl Subscriber for Recorder {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}

    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut recorded = RecordedEvent {
            level: *event.metadata().level(),
            fields: BTreeMap::new(),
        };
        event.record(&mut recorded);
        self.0.lock().push(recorded);
    }

    fn enter(&self, _: &span::Id) {}

    fn exit(&self, _: &span::Id) {}
}

fn check_emission(level: Level, quota: u64, emit: impl FnOnce(&Cell<u64>)) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let evaluations = Cell::new(0);
    tracing::subscriber::with_default(Recorder(events.clone()), || emit(&evaluations));
    assert_eq!(evaluations.get(), quota, "suppressed fields must stay lazy");
    let events = events.lock();
    assert_eq!(events.len() as u64, quota);
    for (index, event) in events.iter().enumerate() {
        let mut fields = BTreeMap::from([(VALUE_FIELD.to_owned(), (index + 1).to_string())]);
        if index + 1 == events.len() {
            fields.insert(DROPPED_FIELD.to_owned(), "0".to_owned());
        }
        assert_eq!(*event, RecordedEvent { level, fields });
    }
}

fn check_configurations(level: Level, quotas: &[u64], mut emit: impl FnMut(usize, &Cell<u64>)) {
    for (configuration, &quota) in quotas.iter().enumerate() {
        check_emission(level, quota, |evaluations| {
            for _ in 0..quota + EXTRA_ATTEMPTS {
                emit(configuration, evaluations);
            }
        });
    }
}

macro_rules! check_macro_forms {
    ($emit:ident, [$($prefix:tt)*], $level:expr) => {{
        let default_quota = u64::from(EVENTS_PER_PERIOD);
        let custom_quota = u64::from(CUSTOM_LIMIT);
        check_emission($level, default_quota, |evaluations| {
            for _ in 0..default_quota + EXTRA_ATTEMPTS {
                crate::$emit!($($prefix)* value = {
                    evaluations.set(evaluations.get() + 1);
                    evaluations.get()
                });
            }
        });
        check_emission($level, default_quota, |evaluations| {
            for _ in 0..default_quota + EXTRA_ATTEMPTS {
                crate::$emit!($($prefix)* period: u32::MAX, value = {
                    evaluations.set(evaluations.get() + 1);
                    evaluations.get()
                });
            }
        });
        check_emission($level, custom_quota, |evaluations| {
            for _ in 0..custom_quota + EXTRA_ATTEMPTS {
                crate::$emit!($($prefix)* limit: CUSTOM_LIMIT, value = {
                    evaluations.set(evaluations.get() + 1);
                    evaluations.get()
                });
            }
        });
        check_emission($level, custom_quota, |evaluations| {
            for _ in 0..custom_quota + EXTRA_ATTEMPTS {
                crate::$emit!($($prefix)* period: u32::MAX, limit: CUSTOM_LIMIT, value = {
                    evaluations.set(evaluations.get() + 1);
                    evaluations.get()
                });
            }
        });
    }};
}

macro_rules! check_runtime_configuration {
    ($emit:ident, [$($prefix:tt)*], $level:expr) => {{
        let default_quota = u64::from(EVENTS_PER_PERIOD);
        let custom_quota = u64::from(CUSTOM_LIMIT);
        let expanded_quota = u64::from(EXPANDED_LIMIT);
        check_configurations($level, &[default_quota, default_quota], |configuration, evaluations| {
            crate::$emit!(
                $($prefix)* period: u32::MAX - configuration as u32,
                value = evaluations.replace(evaluations.get() + 1) + 1
            );
        });
        check_configurations($level, &[custom_quota, expanded_quota], |configuration, evaluations| {
            crate::$emit!(
                $($prefix)* limit: CUSTOM_LIMIT + configuration as u32,
                value = evaluations.replace(evaluations.get() + 1) + 1
            );
        });
        check_configurations(
            $level,
            &[custom_quota, expanded_quota, expanded_quota],
            |configuration, evaluations| {
                crate::$emit!(
                    $($prefix)* period: u32::MAX - u32::from(configuration == 2),
                    limit: if configuration == 0 {
                        CUSTOM_LIMIT
                    } else {
                        EXPANDED_LIMIT
                    },
                    value = evaluations.replace(evaluations.get() + 1) + 1
                );
            },
        );
    }};
}

// Test: Emit errors through every configuration form past each call-site quota.
// Expected: Error events preserve fields, report the boundary, and skip
//           suppressed field evaluations.
#[test]
fn error_macro_preserves_events_and_limits_each_call_site() {
    let _serial = TEST_SERIAL.lock();
    check_macro_forms!(error_ratelimited, [], Level::ERROR);
}

// Test: Emit warnings through every configuration form past each quota.
// Expected: Warning events preserve fields, report the boundary, and skip
//           suppressed field evaluations.
#[test]
fn warn_macro_preserves_events_and_limits_each_call_site() {
    let _serial = TEST_SERIAL.lock();
    check_macro_forms!(warn_ratelimited, [], Level::WARN);
}

// Test: Emit info events through every configuration form past each quota.
// Expected: Info events preserve fields, report the boundary, and skip
//           suppressed field evaluations.
#[test]
fn info_macro_preserves_events_and_limits_each_call_site() {
    let _serial = TEST_SERIAL.lock();
    check_macro_forms!(info_ratelimited, [], Level::INFO);
}

// Test: Emit all five static levels through all four configuration forms.
// Expected: Every level, field, and independent quota survives static macro
//           dispatch.
#[test]
fn static_event_macro_preserves_all_levels_and_configuration_forms() {
    let _serial = TEST_SERIAL.lock();
    check_macro_forms!(event_ratelimited_static, [level: ERROR,], Level::ERROR);
    check_macro_forms!(event_ratelimited_static, [level: WARN,], Level::WARN);
    check_macro_forms!(event_ratelimited_static, [level: INFO,], Level::INFO);
    check_macro_forms!(event_ratelimited_static, [level: DEBUG,], Level::DEBUG);
    check_macro_forms!(event_ratelimited_static, [level: TRACE,], Level::TRACE);
}

// Test: Pass runtime levels through all four dynamic event configuration forms.
// Expected: Every level routes correctly with independent budgets and lazy
//           field evaluation.
#[test]
fn dynamic_event_macro_preserves_all_levels_and_configuration_forms() {
    let _serial = TEST_SERIAL.lock();
    for level in [
        Level::ERROR,
        Level::WARN,
        Level::INFO,
        Level::DEBUG,
        Level::TRACE,
    ] {
        check_macro_forms!(event_ratelimited, [level,], level);
    }
}

// Test: Change period and quota independently at each configurable macro site.
// Expected: Changed expressions reset exhausted budgets and discard prior
//           drops.
#[test]
fn macros_apply_runtime_configuration_changes() {
    let _serial = TEST_SERIAL.lock();
    check_runtime_configuration!(error_ratelimited, [], Level::ERROR);
    check_runtime_configuration!(warn_ratelimited, [], Level::WARN);
    check_runtime_configuration!(info_ratelimited, [], Level::INFO);
    check_runtime_configuration!(event_ratelimited_static, [level: DEBUG,], Level::DEBUG);
    let level = Level::TRACE;
    check_runtime_configuration!(event_ratelimited, [level,], level);
}

// Test: Bypass a fresh limiter, then disable bypass and consume its full quota.
// Expected: Bypassed events spend no budget and produce no synthetic drop
//           report.
#[test]
fn global_bypass_preserves_a_fresh_budget() {
    let _serial = TEST_SERIAL.lock();
    let _restore = RestoreRateLimiting;
    let limiter = RateLimiter::new(u32::MAX, CUSTOM_LIMIT);
    disable_rate_limiting(true);
    for _ in 0..4 {
        assert!(matches!(limiter.event(), Ok(None)));
    }
    disable_rate_limiting(false);
    assert!(matches!(limiter.event(), Ok(None)));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
}

// Test: Reconfigure both settings after zero quota has suppressed events.
// Expected: The new single-event quota discards old drops and enforces its
//           boundary.
#[test]
fn simultaneous_reconfiguration_recovers_from_zero_quota() {
    let _serial = TEST_SERIAL.lock();
    let limiter = RateLimiter::new(u32::MAX, 0);
    for _ in 0..3 {
        assert!(limiter.event().is_err());
    }
    assert!(matches!(
        limiter.event_with_config(Some(u32::MAX - 1), Some(1)),
        Ok(Some(0))
    ));
    assert!(limiter.event().is_err());
    assert!(
        limiter
            .event_with_config(Some(u32::MAX - 1), Some(1))
            .is_err()
    );
}
