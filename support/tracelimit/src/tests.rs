// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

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

static TEST_SERIAL: Mutex<()> = Mutex::new(());

struct RestoreRateLimiting;

impl Drop for RestoreRateLimiting {
    fn drop(&mut self) {
        disable_rate_limiting(false);
    }
}

// Test: Consume the default quota and submit further events within the same period.
// Expected: Ten events are admitted, the tenth reports zero prior drops, and subsequent events are suppressed.
#[test]
fn default_quota_reports_the_last_admitted_event() {
    let _serial = TEST_SERIAL.lock();
    let limiter = RateLimiter::new_default();
    for _ in 0..9 {
        assert!(matches!(limiter.event(), Ok(None)));
    }
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
    assert!(limiter.event().is_err());
}

// Test: Suppress three events, expire the period without sleeping, and consume the next period's quota.
// Expected: The first resumed event reports exactly three drops once, and the next quota boundary reports zero new drops.
#[test]
fn expired_period_reports_missed_events_exactly_once() {
    let _serial = TEST_SERIAL.lock();
    let limiter = RateLimiter::new(60_000, 2);
    assert!(matches!(limiter.event(), Ok(None)));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    for _ in 0..3 {
        assert!(limiter.event().is_err());
    }
    limiter.state.lock().start = Some(
        Instant::now()
            .checked_sub(Duration::from_secs(61))
            .expect("representable expired period"),
    );
    assert!(matches!(limiter.event(), Ok(Some(3))));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
}

// Test: Resubmit unchanged configuration while exhausted, then independently change quota and period.
// Expected: Unchanged settings do not evade suppression; a real change starts a clean budget with no stale missed-event report.
#[test]
fn reconfiguration_resets_only_when_parameters_change() {
    let _serial = TEST_SERIAL.lock();
    let limiter = RateLimiter::new(60_000, 2);
    assert!(matches!(limiter.event(), Ok(None)));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
    assert!(limiter.event_with_config(Some(60_000), Some(2)).is_err());
    assert!(matches!(limiter.event_with_config(None, Some(3)), Ok(None)));
    assert!(matches!(limiter.event(), Ok(None)));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
    assert!(matches!(
        limiter.event_with_config(Some(120_000), None),
        Ok(None)
    ));
    assert!(matches!(limiter.event(), Ok(None)));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
}

// Test: Submit an event while the limiter state is locked, then release it and exercise a zero quota.
// Expected: Contention suppresses without blocking or spending the budget, and a zero quota admits no events.
#[test]
fn contention_and_zero_quota_never_grant_extra_budget() {
    let _serial = TEST_SERIAL.lock();
    let limiter = RateLimiter::new(60_000, 2);
    let held = limiter.state.lock();
    assert!(limiter.event().is_err());
    drop(held);
    assert!(matches!(limiter.event(), Ok(None)));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
    let zero = RateLimiter::new(60_000, 0);
    assert!(zero.event().is_err());
    assert!(zero.event().is_err());
}

// Test: Bypass an exhausted limiter and a contended limiter, then reenable it after a configuration request during bypass.
// Expected: Bypass admits events without spending or reconfiguring state; reenabling restores the original exhausted budget.
//       Expiring the period reports only the two genuinely suppressed events.
#[test]
fn global_bypass_does_not_spend_or_reconfigure_budget() {
    let _serial = TEST_SERIAL.lock();
    let _restore = RestoreRateLimiting;
    let limiter = RateLimiter::new(60_000, 1);
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
    disable_rate_limiting(true);
    let held = limiter.state.lock();
    for _ in 0..3 {
        assert!(matches!(
            limiter.event_with_config(Some(120_000), Some(4)),
            Ok(None)
        ));
    }
    drop(held);
    disable_rate_limiting(false);
    assert!(limiter.event().is_err());
    limiter.state.lock().start = Some(
        Instant::now()
            .checked_sub(Duration::from_secs(61))
            .expect("representable expired period"),
    );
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
        let mut fields = BTreeMap::from([("value".to_owned(), (index + 1).to_string())]);
        if index + 1 == events.len() {
            fields.insert("dropped_ratelimited".to_owned(), "0".to_owned());
        }
        assert_eq!(*event, RecordedEvent { level, fields });
    }
}

fn check_configurations(level: Level, quotas: &[u64], mut emit: impl FnMut(usize, &Cell<u64>)) {
    for (configuration, &quota) in quotas.iter().enumerate() {
        check_emission(level, quota, |evaluations| {
            for _ in 0..quota + 2 {
                emit(configuration, evaluations);
            }
        });
    }
}

macro_rules! check_macro_forms {
    ($emit:ident, [$($prefix:tt)*], $level:expr) => {{
        check_emission($level, 10, |evaluations| {
            for _ in 0..12 {
                crate::$emit!($($prefix)* value = {
                    evaluations.set(evaluations.get() + 1);
                    evaluations.get()
                });
            }
        });
        check_emission($level, 10, |evaluations| {
            for _ in 0..12 {
                crate::$emit!($($prefix)* period: u32::MAX, value = {
                    evaluations.set(evaluations.get() + 1);
                    evaluations.get()
                });
            }
        });
        check_emission($level, 2, |evaluations| {
            for _ in 0..4 {
                crate::$emit!($($prefix)* limit: 2, value = {
                    evaluations.set(evaluations.get() + 1);
                    evaluations.get()
                });
            }
        });
        check_emission($level, 2, |evaluations| {
            for _ in 0..4 {
                crate::$emit!($($prefix)* period: u32::MAX, limit: 2, value = {
                    evaluations.set(evaluations.get() + 1);
                    evaluations.get()
                });
            }
        });
    }};
}

macro_rules! check_runtime_configuration {
    ($emit:ident, [$($prefix:tt)*], $level:expr) => {{
        check_configurations($level, &[10, 10], |configuration, evaluations| {
            crate::$emit!(
                $($prefix)* period: u32::MAX - configuration as u32,
                value = evaluations.replace(evaluations.get() + 1) + 1
            );
        });
        check_configurations($level, &[2, 3], |configuration, evaluations| {
            crate::$emit!(
                $($prefix)* limit: 2 + configuration as u32,
                value = evaluations.replace(evaluations.get() + 1) + 1
            );
        });
        check_configurations($level, &[2, 3, 3], |configuration, evaluations| {
            crate::$emit!(
                $($prefix)* period: u32::MAX - u32::from(configuration == 2),
                limit: if configuration == 0 { 2 } else { 3 },
                value = evaluations.replace(evaluations.get() + 1) + 1
            );
        });
    }};
}

// Test: Emit errors through every configuration form beyond each call site's quota.
// Expected: Error events preserve fields, report the boundary and skip suppressed fields.
#[test]
fn error_macro_preserves_events_and_limits_each_call_site() {
    let _serial = TEST_SERIAL.lock();
    check_macro_forms!(error_ratelimited, [], Level::ERROR);
}

// Test: Emit warnings through every configuration form beyond each call site's quota.
// Expected: Warning events preserve fields, report the boundary and skip suppressed fields.
#[test]
fn warn_macro_preserves_events_and_limits_each_call_site() {
    let _serial = TEST_SERIAL.lock();
    check_macro_forms!(warn_ratelimited, [], Level::WARN);
}

// Test: Emit information through every configuration form beyond each call site's quota.
// Expected: Info events preserve fields, report the boundary and skip suppressed fields.
#[test]
fn info_macro_preserves_events_and_limits_each_call_site() {
    let _serial = TEST_SERIAL.lock();
    check_macro_forms!(info_ratelimited, [], Level::INFO);
}

// Test: Emit all five static levels through all four configuration forms.
// Expected: Every level, field and independent quota survives static macro dispatch.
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
// Expected: Every level routes correctly with independent budgets and lazy fields.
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

// Test: Change period and quota independently at each configurable macro call site.
// Expected: Changed expressions reset exhausted budgets and discard prior drops.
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
// Expected: Bypassed events spend no budget and no synthetic drop report is created.
#[test]
fn global_bypass_preserves_a_fresh_budget() {
    let _serial = TEST_SERIAL.lock();
    let _restore = RestoreRateLimiting;
    let limiter = RateLimiter::new(u32::MAX, 2);
    disable_rate_limiting(true);
    for _ in 0..4 {
        assert!(matches!(limiter.event(), Ok(None)));
    }
    disable_rate_limiting(false);
    assert!(matches!(limiter.event(), Ok(None)));
    assert!(matches!(limiter.event(), Ok(Some(0))));
    assert!(limiter.event().is_err());
}

// Test: Reconfigure both settings after zero quota has suppressed several events.
// Expected: The new single-event quota discards old drops and enforces its boundary.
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
