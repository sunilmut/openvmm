// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Findings that point at likely problems in the tables.

use crate::EventSnapshot;
use crate::HEARTBEAT_NAMES;
use crate::LEVEL_ERROR;
use crate::SlotSnapshot;
use crate::StatsSnapshot;
use crate::flags;
use crate::phase;
use crate::slot_state;

/// FILETIME units per second.
pub const FILETIME_PER_SEC: u64 = 10_000_000;

/// Extra time an operation gets beyond its timeout before it is reported
/// as stuck. The actor's timer can fire late on a loaded host.
const STUCK_GRACE_SECS: u64 = 10;

/// Destroy waits at most a few seconds for each step of teardown, so a
/// worker destroying for longer is stuck.
const DESTROY_STUCK_SECS: u64 = 30;

/// How bad a finding is.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Likely a problem.
    Warning,
    /// Almost certainly a problem.
    Error,
}

/// What a finding is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An operation outlived its timeout.
    OpStuck,
    /// An operation is in flight but within its timeout.
    OpInFlight,
    /// `openvmm.exe` exited while the host still holds the worker.
    WorkerExited,
    /// The last operation failed.
    LastOpFailed,
    /// Teardown is taking too long.
    DestroyStuck,
    /// The guest's heartbeat was lost.
    HeartbeatLost,
    /// The VM logged errors.
    Errors,
    /// Some VMs got no slot.
    SlotsExhausted,
    /// A slot is in use, but no context exists.
    OrphanSlot,
}

/// One finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// How bad it is.
    pub severity: Severity,
    /// What it is about.
    pub kind: Kind,
    /// The slot it is about, if any.
    pub slot: Option<u32>,
    /// What was found.
    pub message: String,
    /// What to look at next.
    pub hint: String,
}

fn secs_between(earlier: u64, later: u64) -> u64 {
    later.saturating_sub(earlier) / FILETIME_PER_SEC
}

/// Returns findings for the tables at time `now`, most severe first.
pub fn diagnose(
    stats: &StatsSnapshot,
    slots: &[SlotSnapshot],
    events: &[EventSnapshot],
    now: u64,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for slot in slots.iter().filter(|s| s.state == slot_state::IN_USE) {
        diagnose_slot(slot, events, now, &mut findings);
    }
    if stats.slots_exhausted > 0 {
        findings.push(Finding {
            severity: Severity::Info,
            kind: Kind::SlotsExhausted,
            slot: None,
            message: format!(
                "{} VM(s) got no debug slot because all {} were in use",
                stats.slots_exhausted,
                crate::SLOT_COUNT
            ),
            hint: "those VMs still log to ETW and to the event ring".to_owned(),
        });
    }
    if stats.contexts_live == 0 && slots.iter().any(|s| s.state == slot_state::IN_USE) {
        findings.push(Finding {
            severity: Severity::Warning,
            kind: Kind::OrphanSlot,
            slot: None,
            message: "slots are in use, but no adapter context is live".to_owned(),
            hint: "every VM trace holds its context, so this points at a leaked trace \
                   or a host that freed a context it still uses"
                .to_owned(),
        });
    }
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    findings
}

fn diagnose_slot(
    slot: &SlotSnapshot,
    events: &[EventSnapshot],
    now: u64,
    findings: &mut Vec<Finding>,
) {
    let index = Some(slot.index);
    let vm = &slot.vm_id;
    let log_hint = if slot.worker_log.is_empty() {
        String::new()
    } else {
        format!("; worker log: {}", slot.worker_log)
    };

    if slot.in_flight_id != 0 {
        let age = secs_between(slot.in_flight_since, now);
        let timeout = slot.in_flight_timeout_ms / 1000;
        let stuck = age > timeout + STUCK_GRACE_SECS;
        findings.push(Finding {
            severity: if stuck {
                Severity::Error
            } else {
                Severity::Info
            },
            kind: if stuck {
                Kind::OpStuck
            } else {
                Kind::OpInFlight
            },
            slot: index,
            message: format!(
                "VM {vm}: operation {} ({}) in flight for {age}s, timeout {timeout}s",
                slot.in_flight_id, slot.in_flight_op
            ),
            hint: if stuck {
                format!(
                    "the actor should have timed it out; it is likely blocked. Look for the \
                     'openvmm-hyperv-{vm}' thread with ~*k and check openvmm.exe PID {}{log_hint}",
                    slot.pid
                )
            } else {
                format!("openvmm.exe PID {} is handling it{log_hint}", slot.pid)
            },
        });
    }

    if slot.has(flags::PROCESS_EXITED) && slot.phase == phase::LAUNCHED {
        let code = if slot.has(flags::EXIT_CODE) {
            format!("0x{:x}", slot.exit_code)
        } else {
            "unknown".to_owned()
        };
        findings.push(Finding {
            severity: Severity::Error,
            kind: Kind::WorkerExited,
            slot: index,
            message: format!(
                "VM {vm}: openvmm.exe PID {} exited (code {code}) while the host still \
                 holds the worker",
                slot.pid
            ),
            hint: format!("the worker log usually says why{log_hint}"),
        });
    }

    if slot.last_op_id != 0 && (slot.last_op_hr as i32) < 0 {
        findings.push(Finding {
            severity: Severity::Warning,
            kind: Kind::LastOpFailed,
            slot: index,
            message: format!(
                "VM {vm}: last operation {} ({}) failed with 0x{:08x}",
                slot.last_op_id, slot.last_op, slot.last_op_hr
            ),
            hint: format!("!ovmm events -vm {} shows the error chain", slot.index),
        });
    }

    if slot.phase == phase::DESTROYING {
        let age = secs_between(slot.phase_since, now);
        if age > DESTROY_STUCK_SECS {
            findings.push(Finding {
                severity: Severity::Warning,
                kind: Kind::DestroyStuck,
                slot: index,
                message: format!("VM {vm}: teardown has not finished after {age}s"),
                hint: format!(
                    "destroy waits for TeardownVM, Quit, and process exit; check openvmm.exe \
                     PID {}{log_hint}",
                    slot.pid
                ),
            });
        }
    }

    if slot.has(flags::VM_CREATED)
        && slot.has(flags::IC_VALID)
        && HEARTBEAT_NAMES.get(slot.heartbeat as usize) == Some(&"LostCommunication")
    {
        findings.push(Finding {
            severity: Severity::Warning,
            kind: Kind::HeartbeatLost,
            slot: index,
            message: format!("VM {vm}: the guest's heartbeat was lost"),
            hint: "the guest may be hung or crashed; check its serial console".to_owned(),
        });
    }

    let errors = events
        .iter()
        .filter(|e| {
            e.level == LEVEL_ERROR && e.slot == slot.index && e.generation == slot.generation
        })
        .count();
    if errors > 0 {
        findings.push(Finding {
            severity: Severity::Info,
            kind: Kind::Errors,
            slot: index,
            message: format!("VM {vm}: {errors} error(s) in the event ring"),
            hint: format!("!ovmm events -vm {} -level error", slot.index),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    const NOW: u64 = 1_000 * FILETIME_PER_SEC;

    fn live_slot() -> SlotSnapshot {
        SlotSnapshot {
            index: 3,
            state: slot_state::IN_USE,
            generation: 1,
            phase: phase::LAUNCHED,
            vm_id: "vm".to_owned(),
            pid: 77,
            ..Default::default()
        }
    }

    fn kinds(findings: &[Finding]) -> Vec<Kind> {
        findings.iter().map(|f| f.kind.clone()).collect()
    }

    // Test: A live VM with nothing unusual.
    // Expected: No findings.
    #[test]
    fn healthy_vm_has_no_findings() {
        let stats = StatsSnapshot {
            contexts_live: 1,
            ..Default::default()
        };
        assert_eq!(diagnose(&stats, &[live_slot()], &[], NOW), []);
    }

    // Test: Operations in flight just within, and well past, their timeout
    // plus grace.
    // Expected: The first is informational; the second is reported as stuck
    // and listed first.
    #[test]
    fn op_past_timeout_is_stuck() {
        let stats = StatsSnapshot {
            contexts_live: 1,
            ..Default::default()
        };
        let mut ok = live_slot();
        ok.in_flight_id = 1;
        ok.in_flight_timeout_ms = 60_000;
        ok.in_flight_since = NOW - (60 + STUCK_GRACE_SECS) * FILETIME_PER_SEC;
        let mut stuck = ok.clone();
        stuck.index = 4;
        stuck.in_flight_since = NOW - 200 * FILETIME_PER_SEC;
        let findings = diagnose(&stats, &[ok, stuck], &[], NOW);
        assert_eq!(kinds(&findings), [Kind::OpStuck, Kind::OpInFlight]);
        assert_eq!(findings[0].slot, Some(4));
    }

    // Test: A worker whose process exited, with a failed last operation and
    // an error logged in the current and a previous generation; and a
    // released slot with the same problems.
    // Expected: The live worker reports the exit, the failure, and one
    // error; the released slot reports nothing.
    #[test]
    fn exited_worker_and_errors() {
        let stats = StatsSnapshot {
            contexts_live: 1,
            ..Default::default()
        };
        let mut slot = live_slot();
        slot.flags = flags::PROCESS_EXITED | flags::EXIT_CODE;
        slot.exit_code = 0xc000_0005;
        slot.last_op_id = 2;
        slot.last_op_hr = 0x8000_4005;
        let mut released = slot.clone();
        released.index = 5;
        released.state = slot_state::RELEASED;
        let event = |generation| EventSnapshot {
            seq: 0,
            time: 0,
            thread_id: 0,
            level: LEVEL_ERROR,
            slot: 3,
            generation,
            text: String::new(),
        };
        let findings = diagnose(&stats, &[slot, released], &[event(1), event(0)], NOW);
        assert_eq!(
            kinds(&findings),
            [Kind::WorkerExited, Kind::LastOpFailed, Kind::Errors]
        );
        assert!(findings[0].message.contains("0xc0000005"));
        assert!(findings[2].message.contains("1 error"));
    }

    // Test: Slots in use with no live context, and exhausted slots.
    // Expected: Both are reported.
    #[test]
    fn process_wide_findings() {
        let stats = StatsSnapshot {
            contexts_live: 0,
            slots_exhausted: 2,
            ..Default::default()
        };
        let findings = diagnose(&stats, &[live_slot()], &[], NOW);
        assert_eq!(kinds(&findings), [Kind::OrphanSlot, Kind::SlotsExhausted]);
    }
}
