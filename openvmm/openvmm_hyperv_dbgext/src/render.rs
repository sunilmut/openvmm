// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Renders `!ovmm` output as DML.

use crate::args::EventFilter;
use crate::args::VmSelector;
use crate::read::Snapshot;
use openvmm_hyperv_adapter_debug::APP_STATE_NAMES;
use openvmm_hyperv_adapter_debug::EventSnapshot;
use openvmm_hyperv_adapter_debug::HEARTBEAT_NAMES;
use openvmm_hyperv_adapter_debug::LEVEL_ERROR;
use openvmm_hyperv_adapter_debug::LEVEL_WARN;
use openvmm_hyperv_adapter_debug::NO_SLOT;
use openvmm_hyperv_adapter_debug::SLOT_COUNT;
use openvmm_hyperv_adapter_debug::SlotSnapshot;
use openvmm_hyperv_adapter_debug::diagnose::FILETIME_PER_SEC;
use openvmm_hyperv_adapter_debug::diagnose::Finding;
use openvmm_hyperv_adapter_debug::diagnose::Severity;
use openvmm_hyperv_adapter_debug::diagnose::diagnose;
use openvmm_hyperv_adapter_debug::flags;
use openvmm_hyperv_adapter_debug::phase;
use openvmm_hyperv_adapter_debug::slot_state;
use std::fmt::Write as _;

/// DML output.
#[derive(Default)]
pub struct Out {
    dml: String,
}

/// Escapes `text` for DML.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

impl Out {
    /// Appends plain text.
    pub fn text(&mut self, text: &str) -> &mut Self {
        self.dml.push_str(&escape(text));
        self
    }

    /// Appends a line break.
    pub fn nl(&mut self) -> &mut Self {
        self.dml.push('\n');
        self
    }

    /// Appends a line of plain text.
    pub fn line(&mut self, text: &str) -> &mut Self {
        self.text(text).nl()
    }

    /// Appends bold text.
    pub fn bold(&mut self, text: &str) -> &mut Self {
        let _ = write!(self.dml, "<b>{}</b>", escape(text));
        self
    }

    /// Appends text in a debugger color: `err`, `warnfg`, `emphfg`, ...
    pub fn color(&mut self, fg: &str, text: &str) -> &mut Self {
        let _ = write!(self.dml, "<col fg=\"{fg}\">{}</col>", escape(text));
        self
    }

    /// Appends a link that runs `command`.
    pub fn link(&mut self, label: &str, command: &str) -> &mut Self {
        let _ = write!(
            self.dml,
            "<link cmd=\"{}\">{}</link>",
            escape(command),
            escape(label)
        );
        self
    }

    /// Returns the DML.
    pub fn into_dml(self) -> String {
        self.dml
    }
}

/// Formats a FILETIME as UTC.
pub fn format_time(filetime: u64) -> String {
    if filetime == 0 {
        return "-".to_owned();
    }
    let unix_100ns = filetime.saturating_sub(116_444_736_000_000_000);
    let secs = unix_100ns / FILETIME_PER_SEC;
    let millis = (unix_100ns % FILETIME_PER_SEC) / 10_000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

/// Converts days since 1970-01-01 to a proleptic Gregorian date.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Formats the time from `then` to `now`, such as `5m12s`.
pub fn format_duration(then: u64, now: u64) -> String {
    if then == 0 {
        return "-".to_owned();
    }
    if then > now {
        return "0s".to_owned();
    }
    let tenths = (now - then) / (FILETIME_PER_SEC / 10);
    let secs = tenths / 10;
    match secs {
        0..60 => format!("{}.{}s", secs, tenths % 10),
        60..3600 => format!("{}m{:02}s", secs / 60, secs % 60),
        3600..86_400 => format!("{}h{:02}m", secs / 3600, (secs / 60) % 60),
        _ => format!("{}d{:02}h", secs / 86_400, (secs / 3600) % 24),
    }
}

/// Returns a well-known name for `hr`.
pub fn hresult_name(hr: u32) -> Option<&'static str> {
    Some(match hr {
        0 => "S_OK",
        0x8000_4004 => "E_ABORT",
        0x8000_4005 => "E_FAIL",
        0x8007_0005 => "E_ACCESSDENIED",
        0x8007_000e => "E_OUTOFMEMORY",
        0x8007_0015 => "ERROR_NOT_READY",
        0x8007_0057 => "E_INVALIDARG",
        0x8007_042b => "ERROR_PROCESS_ABORTED",
        0x8007_04c7 => "ERROR_CANCELLED",
        0x8007_05b4 => "ERROR_TIMEOUT",
        0x8007_139f => "ERROR_INVALID_STATE",
        0x800b_0100 => "TRUST_E_NOSIGNATURE",
        0x800b_0109 => "CERT_E_UNTRUSTEDROOT",
        _ => return None,
    })
}

fn format_hr(hr: u32) -> String {
    match hresult_name(hr) {
        Some(name) => format!("0x{hr:08x} ({name})"),
        None => format!("0x{hr:08x}"),
    }
}

/// One-word state of a VM, from its flags and phase.
pub fn vm_state(slot: &SlotSnapshot) -> &'static str {
    if slot.state == slot_state::RELEASED {
        "gone"
    } else if slot.phase == phase::DESTROYED {
        "destroyed"
    } else if slot.phase == phase::DESTROYING {
        "destroying"
    } else if slot.has(flags::PROCESS_EXITED) {
        "exited"
    } else if slot.has(flags::HALTED) {
        "halted"
    } else if slot.has(flags::VM_CREATED) {
        "created"
    } else if slot.phase == phase::LAUNCHED {
        "launched"
    } else {
        "configured"
    }
}

fn heartbeat(slot: &SlotSnapshot) -> String {
    if !slot.has(flags::IC_VALID) {
        return "unknown".to_owned();
    }
    let status = HEARTBEAT_NAMES
        .get(slot.heartbeat as usize)
        .copied()
        .unwrap_or("?");
    let app = APP_STATE_NAMES
        .get(slot.app_state as usize)
        .copied()
        .unwrap_or("?");
    format!("{status}, application {app}")
}

fn vm_link(out: &mut Out, slot: &SlotSnapshot) {
    out.link(
        &format!("{:>3}", slot.index),
        &format!("!ovmm vm {}", slot.index),
    );
}

/// Picks the VM that a selector names.
pub fn select<'a>(
    snapshot: &'a Snapshot,
    selector: &VmSelector,
) -> Result<&'a SlotSnapshot, String> {
    let used = snapshot.slots.iter().filter(|s| s.is_used());
    let matches: Vec<_> = match selector {
        VmSelector::Index(index) => {
            return snapshot
                .slots
                .get(*index as usize)
                .filter(|s| s.is_used())
                .ok_or_else(|| format!("slot {index} is not in use"));
        }
        VmSelector::Pid(pid) => used.filter(|s| s.pid == *pid).collect(),
        VmSelector::VmId(prefix) => used
            .filter(|s| {
                s.vm_id
                    .to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
            })
            .collect(),
    };
    // Prefer a live VM over released ones with the same ID or PID.
    let live: Vec<_> = matches
        .iter()
        .copied()
        .filter(|s| s.state == slot_state::IN_USE)
        .collect();
    match (live.as_slice(), matches.as_slice()) {
        ([one], _) | ([], [one]) => Ok(one),
        (_, []) => Err("no VM matches; !ovmm -all lists every slot".to_owned()),
        _ => Err(format!(
            "{} VMs match; use a slot index from !ovmm -all",
            matches.len()
        )),
    }
}

fn findings(out: &mut Out, findings: &[Finding]) {
    if findings.is_empty() {
        out.line("  No problems found.");
        return;
    }
    for finding in findings {
        out.text("  ");
        match finding.severity {
            Severity::Error => out.color("err", "[error]"),
            Severity::Warning => out.color("warnfg", "[warn] "),
            Severity::Info => out.text("[info] "),
        };
        out.text(" ").text(&finding.message);
        if let Some(slot) = finding.slot {
            out.text("  ").link("details", &format!("!ovmm vm {slot}"));
        }
        out.nl();
        out.text("          -> ").line(&finding.hint);
    }
}

fn header(out: &mut Out, snapshot: &Snapshot) {
    let stats = &snapshot.stats;
    let in_use = snapshot
        .slots
        .iter()
        .filter(|s| s.state == slot_state::IN_USE)
        .count();
    out.bold("OpenVMM Hyper-V adapter").text(&format!(
        " (debug root 0x{:x}, layout v{})",
        snapshot.root_address, snapshot.root.version
    ));
    out.nl();
    out.line(&format!(
        "  Contexts: {} live, {} created.  VM slots: {in_use} in use of {SLOT_COUNT} \
         ({} claimed, {} exhausted).  Events written: {}.",
        stats.contexts_live,
        stats.contexts_created,
        stats.slots_claimed,
        stats.slots_exhausted,
        stats.next_event
    ));
    out.line(&format!("  Target time: {}", format_time(snapshot.now)));
}

/// `!ovmm` and `!ovmm summary`.
pub fn summary(snapshot: &Snapshot, all: bool) -> Out {
    let mut out = Out::default();
    header(&mut out, snapshot);
    out.nl();
    let mut shown: Vec<_> = snapshot
        .slots
        .iter()
        .filter(|s| s.state == slot_state::IN_USE || (all && s.state == slot_state::RELEASED))
        .collect();
    shown.sort_by_key(|s| s.created);
    if shown.is_empty() {
        out.line(if all {
            "  No VMs have used the adapter since it was loaded."
        } else {
            "  No live VMs."
        });
    } else {
        out.bold(&format!(
            "  {:>3}  {:<36}  {:>6}  {:<10}  {:<24}  {}",
            "#", "VM ID", "PID", "State", "In flight", "Last operation"
        ));
        out.nl();
        for slot in shown {
            out.text("  ");
            vm_link(&mut out, slot);
            let in_flight = if slot.in_flight_id != 0 {
                format!(
                    "#{} {} {}",
                    slot.in_flight_id,
                    slot.in_flight_op,
                    format_duration(slot.in_flight_since, snapshot.now)
                )
            } else {
                "-".to_owned()
            };
            out.text(&format!(
                "  {:<36}  {:>6}  {:<10}  {:<24}  ",
                slot.vm_id,
                slot.pid,
                vm_state(slot),
                in_flight
            ));
            if slot.last_op_id != 0 {
                let text = format!("#{} {} ", slot.last_op_id, slot.last_op);
                out.text(&text);
                if (slot.last_op_hr as i32) < 0 {
                    out.color("err", &format_hr(slot.last_op_hr));
                } else {
                    out.text("ok");
                }
            } else {
                out.text("-");
            }
            out.nl();
        }
    }
    out.nl();
    out.bold("Findings").nl();
    findings(
        &mut out,
        &diagnose(
            &snapshot.stats,
            &snapshot.slots,
            &snapshot.events,
            snapshot.now,
        ),
    );
    out.nl();
    out.text("More: ")
        .link("all slots", "!ovmm -all")
        .text("  ")
        .link("recent events", "!ovmm events")
        .text("  ")
        .link("errors and warnings", "!ovmm events -level warn")
        .text("  ")
        .link("help", "!ovmm help")
        .nl();
    out
}

fn field(out: &mut Out, name: &str, value: &str) {
    out.text(&format!("  {name:<15}")).line(value);
}

/// `!ovmm vm`.
pub fn vm(snapshot: &Snapshot, slot: &SlotSnapshot) -> Out {
    let now = snapshot.now;
    let mut out = Out::default();
    out.bold(&format!("VM {}", slot.vm_id)).text(&format!(
        "  (slot {}, generation {}, {})",
        slot.index,
        slot.generation,
        slot_state::name(slot.state)
    ));
    out.nl();
    field(&mut out, "State", vm_state(slot));
    field(
        &mut out,
        "Phase",
        &format!(
            "{} for {}",
            phase::name(slot.phase),
            format_duration(slot.phase_since, now)
        ),
    );
    field(&mut out, "Flags", &flags::describe(slot.flags));
    let mut process = format!("PID {}", slot.pid);
    if slot.has(flags::EXIT_CODE) {
        let _ = write!(process, ", exited with {}", format_hr(slot.exit_code));
    } else if slot.has(flags::PROCESS_EXITED) {
        process.push_str(", exited");
    }
    field(&mut out, "openvmm.exe", &process);
    field(&mut out, "Worker handle", &format!("0x{:x}", slot.handle));
    field(&mut out, "Context", &format!("0x{:x}", slot.context));
    field(&mut out, "Socket", &slot.socket_path);
    field(&mut out, "Worker log", &slot.worker_log);
    field(
        &mut out,
        "Operations",
        &format!(
            "{} submitted, {} succeeded, {} failed",
            slot.ops_submitted, slot.ops_succeeded, slot.ops_failed
        ),
    );
    if slot.in_flight_id != 0 {
        field(
            &mut out,
            "In flight",
            &format!(
                "#{} {} for {} (timeout {}s)",
                slot.in_flight_id,
                slot.in_flight_op,
                format_duration(slot.in_flight_since, now),
                slot.in_flight_timeout_ms / 1000
            ),
        );
    } else {
        field(&mut out, "In flight", "-");
    }
    if slot.last_op_id != 0 {
        out.text(&format!(
            "  {:<15}#{} {} -> {}, {} ago ",
            "Last operation",
            slot.last_op_id,
            slot.last_op,
            format_hr(slot.last_op_hr),
            format_duration(slot.last_op_done, now)
        ));
        if (slot.last_op_hr as i32) < 0 {
            out.link("!error", &format!("!error 0x{:08x}", slot.last_op_hr));
        }
        out.nl();
    } else {
        field(&mut out, "Last operation", "-");
    }
    field(
        &mut out,
        "Heartbeat",
        &format!("{} (IC generation {})", heartbeat(slot), slot.ic_generation),
    );
    field(&mut out, "Guest resets", &slot.guest_resets.to_string());
    field(&mut out, "Sequence", &slot.sequence.to_string());
    field(
        &mut out,
        "Created",
        &format!(
            "{} ({} ago)",
            format_time(slot.created),
            format_duration(slot.created, now)
        ),
    );
    if slot.released != 0 {
        field(&mut out, "Released", &format_time(slot.released));
    }

    out.nl();
    out.bold("Findings").nl();
    let only: Vec<_> = diagnose(
        &snapshot.stats,
        std::slice::from_ref(slot),
        &snapshot.events,
        now,
    )
    .into_iter()
    .filter(|f| f.slot == Some(slot.index))
    .collect();
    findings(&mut out, &only);

    out.nl();
    let mine: Vec<_> = snapshot
        .events
        .iter()
        .filter(|e| e.slot == slot.index && e.generation == slot.generation)
        .collect();
    out.bold(&format!("Last events ({} in the ring)", mine.len()))
        .text("  ")
        .link("all", &format!("!ovmm events -all -vm {}", slot.index))
        .nl();
    for event in mine.iter().rev().take(10).rev() {
        event_line(&mut out, snapshot, event);
    }

    out.nl();
    out.bold("Next steps").nl();
    if slot.pid != 0 && !slot.has(flags::PROCESS_EXITED) {
        out.line(&format!(
            "  Debug openvmm.exe in another debugger: windbg -p {}",
            slot.pid
        ));
    }
    if !slot.worker_log.is_empty() {
        out.text("  Worker log: ")
            .link(
                "type it",
                &format!(".shell -ci \"\" type \"{}\"", slot.worker_log),
            )
            .text(&format!("  ({})", slot.worker_log))
            .nl();
    }
    out.line(&format!(
        "  The VM's runtime thread is named openvmm-hyperv-{}; list thread names with ~",
        slot.vm_id
    ));
    out
}

fn event_line(out: &mut Out, snapshot: &Snapshot, event: &EventSnapshot) {
    out.text(&format!(
        "  {:>7}  {}  {:>8}  {:>5}  ",
        event.seq,
        format_time(event.time),
        format_duration(event.time, snapshot.now),
        event.thread_id
    ));
    match event.level {
        LEVEL_ERROR => out.color("err", "ERROR"),
        LEVEL_WARN => out.color("warnfg", "WARN "),
        _ => out.text("INFO "),
    };
    out.text("  ");
    let current = snapshot
        .slots
        .get(event.slot as usize)
        .is_some_and(|s| s.generation == event.generation && s.is_used());
    if event.slot == NO_SLOT {
        out.text("  -");
    } else if current {
        out.link(
            &format!("{:>3}", event.slot),
            &format!("!ovmm vm {}", event.slot),
        );
    } else {
        // The slot now holds a later VM.
        out.text(&format!("{:>2}*", event.slot));
    }
    out.text("  ").line(&event.text);
}

/// `!ovmm events`.
pub fn events(snapshot: &Snapshot, filter: &EventFilter) -> Out {
    let grep = filter.grep.as_ref().map(|g| g.to_ascii_lowercase());
    let matching: Vec<_> = snapshot
        .events
        .iter()
        .filter(|e| filter.slot.is_none_or(|s| e.slot == s))
        .filter(|e| e.level <= filter.max_level)
        .filter(|e| {
            grep.as_ref()
                .is_none_or(|g| e.text.to_ascii_lowercase().contains(g))
        })
        .collect();
    let shown = &matching[matching.len().saturating_sub(filter.count)..];
    let mut out = Out::default();
    out.bold(&format!(
        "Events: {} shown, {} match, {} in the ring, {} written",
        shown.len(),
        matching.len(),
        snapshot.events.len(),
        snapshot.stats.next_event
    ));
    out.nl();
    out.line(&format!(
        "  {:>7}  {:<24}  {:>8}  {:>5}  {:<5}  {:>3}  {}",
        "seq", "time (UTC)", "age", "tid", "level", "vm", "message"
    ));
    for event in shown {
        event_line(&mut out, snapshot, event);
    }
    if shown.len() < matching.len() {
        out.text(&format!("  ... {} older; ", matching.len() - shown.len()))
            .link("show all", "!ovmm events -all")
            .nl();
    }
    out.line("  vm: slot of the VM; * means the slot now holds a later VM.");
    out
}

/// `!ovmm diag`.
pub fn diag(snapshot: &Snapshot) -> Out {
    let mut out = Out::default();
    header(&mut out, snapshot);
    out.nl();
    out.bold("Findings").nl();
    findings(
        &mut out,
        &diagnose(
            &snapshot.stats,
            &snapshot.slots,
            &snapshot.events,
            snapshot.now,
        ),
    );
    out
}

/// `!ovmm info`.
pub fn info(snapshot: &Snapshot, module: Option<&str>) -> Out {
    let root = &snapshot.root;
    let mut out = Out::default();
    out.bold("Debug root").nl();
    field(
        &mut out,
        "Address",
        &format!("0x{:x}", snapshot.root_address),
    );
    field(&mut out, "Version", &root.version.to_string());
    field(&mut out, "Tables", &format!("0x{:x}", root.tables));
    field(
        &mut out,
        "Layout",
        &format!(
            "{} slots of {} bytes, {} events of {} bytes, {} bytes in all",
            root.slot_count, root.slot_size, root.event_count, root.event_size, root.tables_size
        ),
    );
    field(&mut out, "Slot 0", &format!("0x{:x}", root.slot_address(0)));
    field(
        &mut out,
        "Event 0",
        &format!("0x{:x}", root.event_address(0)),
    );
    if let Some(module) = module {
        out.text("  With private symbols: ").link(
            &format!("dx {module}!OPENVMM_HYPERV_DEBUG"),
            &format!("dx -r2 {module}!OPENVMM_HYPERV_DEBUG"),
        );
        out.nl();
    }
    out
}

/// `!ovmm help`.
pub fn help() -> Out {
    let mut out = Out::default();
    out.bold("!ovmm - inspect the OpenVMM Hyper-V adapter in vmms.exe or vmcompute.exe")
        .nl();
    out.line(
        "  Reads the adapter's built-in debug tables: one slot per VM worker and a ring of \
         its last 512 diagnostics. Works on a live process and on full dumps.",
    );
    out.nl();
    out.bold("Commands").nl();
    for (syntax, what) in [
        (
            "!ovmm [-all]",
            "Summary: live VMs (-all: also VMs that are gone) and findings",
        ),
        (
            "!ovmm vm <#|pid:N|vmid>",
            "One VM: state, operations, paths, findings, events",
        ),
        (
            "!ovmm events [options]",
            "Diagnostic ring, oldest first. Options: -n N (default 50), -all, -vm #, \
             -level error|warn|info, -grep text",
        ),
        (
            "!ovmm diag",
            "Findings only: stuck operations, exited workers, failures",
        ),
        ("!ovmm info", "Address and layout of the debug tables"),
        ("!ovmm help", "This help"),
    ] {
        out.text(&format!("  {syntax:<26}")).line(what);
    }
    out.nl();
    out.bold("Options for every command").nl();
    out.line("  -m <module>     Module that exports OPENVMM_HYPERV_DEBUG (default openvmm_hyperv_adapter)");
    out.line("  -a <address>    Address of OPENVMM_HYPERV_DEBUG, when symbols do not resolve it");
    out.nl();
    out.bold("Examples").nl();
    for (example, what) in [
        ("!ovmm", "What is running, and is anything wrong?"),
        ("!ovmm vm 0", "Details of slot 0"),
        ("!ovmm vm pid:4242", "The VM whose openvmm.exe has PID 4242"),
        ("!ovmm vm 6f1a", "The VM whose ID starts with 6f1a"),
        ("!ovmm events -level warn", "Recent warnings and errors"),
        (
            "!ovmm events -vm 2 -grep Shutdown",
            "Shutdown messages of slot 2",
        ),
        (
            "!ovmm -a 7ffa`12345000",
            "Use the tables at an explicit address",
        ),
    ] {
        out.text("  ").link(example, example).text(&format!(
            "{:pad$}{what}",
            "",
            pad = 36usize.saturating_sub(example.len())
        ));
        out.nl();
    }
    out.nl();
    out.bold("Notes").nl();
    out.line("  Click a slot number to drill down. Times are UTC; ages are relative to the target's clock.");
    out.line("  While the target runs, a value can be mid-update; break in for a consistent view.");
    out.line("  If the root is not found: .reload /f openvmm_hyperv_adapter.dll, or pass -a.");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read::Snapshot;
    use openvmm_hyperv_adapter_debug::RootImage;
    use openvmm_hyperv_adapter_debug::StatsSnapshot;
    use openvmm_hyperv_adapter_debug::filetime_from_unix;
    use std::time::Duration;
    use test_with_tracing::test;

    const NOW: u64 = 133_000_000_000_000_000;

    fn snapshot(slots: Vec<SlotSnapshot>, events: Vec<EventSnapshot>) -> Snapshot {
        Snapshot {
            root_address: 0x1000,
            root: RootImage {
                signature: openvmm_hyperv_adapter_debug::SIGNATURE,
                version: openvmm_hyperv_adapter_debug::VERSION,
                slot_count: 0,
                slot_size: 0,
                event_count: 0,
                event_size: 0,
                tables_size: 0,
                tables: 0x2000,
            },
            stats: StatsSnapshot {
                contexts_live: 1,
                ..Default::default()
            },
            slots,
            events,
            now: NOW,
        }
    }

    fn slot(index: u32, vm_id: &str, state: u32, pid: u32) -> SlotSnapshot {
        SlotSnapshot {
            index,
            state,
            generation: 1,
            phase: phase::LAUNCHED,
            vm_id: vm_id.to_owned(),
            pid,
            created: NOW - FILETIME_PER_SEC,
            ..Default::default()
        }
    }

    // Test: Format known instants and durations.
    // Expected: The Unix epoch and a leap day come out as calendar dates,
    // and durations pick a readable unit.
    #[test]
    fn time_formatting() {
        assert_eq!(
            format_time(filetime_from_unix(Duration::ZERO)),
            "1970-01-01 00:00:00.000Z"
        );
        assert_eq!(
            format_time(filetime_from_unix(Duration::from_millis(
                951_782_400_000 + 3_723_456
            ))),
            "2000-02-29 01:02:03.456Z"
        );
        let s = FILETIME_PER_SEC;
        assert_eq!(format_duration(NOW - s * 3 / 2, NOW), "1.5s");
        assert_eq!(format_duration(NOW - 312 * s, NOW), "5m12s");
        assert_eq!(format_duration(NOW - 7300 * s, NOW), "2h01m");
        assert_eq!(format_duration(0, NOW), "-");
    }

    // Test: Select VMs by index, PID, and ID prefix when a released slot
    // shares the ID and PID of a live one.
    // Expected: The live VM wins; ambiguous and unknown selectors fail.
    #[test]
    fn selection_prefers_live_vms() {
        let snap = snapshot(
            vec![
                slot(0, "6F1A-old", slot_state::RELEASED, 7),
                slot(1, "6f1a-new", slot_state::IN_USE, 7),
                slot(2, "77aa", slot_state::IN_USE, 8),
                slot(3, "77ab", slot_state::IN_USE, 9),
            ],
            Vec::new(),
        );
        assert_eq!(select(&snap, &VmSelector::Index(0)).unwrap().index, 0);
        assert_eq!(select(&snap, &VmSelector::Pid(7)).unwrap().index, 1);
        assert_eq!(
            select(&snap, &VmSelector::VmId("6f1a".into()))
                .unwrap()
                .index,
            1
        );
        assert!(select(&snap, &VmSelector::VmId("77".into())).is_err());
        assert!(select(&snap, &VmSelector::Pid(1)).is_err());
        assert!(select(&snap, &VmSelector::Index(9)).is_err());
    }

    // Test: Render the summary of a VM with a failed operation whose ID
    // contains DML markup.
    // Expected: The VM links to its details, the failure is named, and the
    // markup is escaped.
    #[test]
    fn summary_links_and_escapes() {
        let mut vm = slot(4, "<vm&1>", slot_state::IN_USE, 42);
        vm.last_op_id = 2;
        vm.last_op = "Start".to_owned();
        vm.last_op_hr = 0x8007_05b4;
        let dml = summary(&snapshot(vec![vm], Vec::new()), false).into_dml();
        assert!(dml.contains("<link cmd=\"!ovmm vm 4\">"), "{dml}");
        assert!(dml.contains("&lt;vm&amp;1&gt;"), "{dml}");
        assert!(dml.contains("ERROR_TIMEOUT"), "{dml}");
        assert!(!dml.contains("<vm&1>"), "{dml}");
    }

    // Test: Filter events by slot, level, and text, keeping the newest.
    // Expected: Only matching events appear, and a reused slot's old events
    // are marked instead of linked.
    #[test]
    fn event_filtering() {
        let event = |seq, slot, generation, level, text: &str| EventSnapshot {
            seq,
            time: NOW,
            thread_id: 1,
            level,
            slot,
            generation,
            text: text.to_owned(),
        };
        let snap = snapshot(
            vec![slot(0, "vm", slot_state::IN_USE, 1)],
            vec![
                event(1, 0, 0, LEVEL_ERROR, "old vm failed"),
                event(
                    2,
                    0,
                    1,
                    openvmm_hyperv_adapter_debug::LEVEL_INFO,
                    "Start begin",
                ),
                event(3, 0, 1, LEVEL_ERROR, "Start failed"),
                event(4, NO_SLOT, 0, LEVEL_ERROR, "context failed"),
            ],
        );
        let dml = events(
            &snap,
            &EventFilter {
                count: 10,
                slot: Some(0),
                max_level: LEVEL_WARN,
                grep: Some("FAILED".to_owned()),
            },
        )
        .into_dml();
        assert!(dml.contains("2 shown, 2 match"), "{dml}");
        assert!(dml.contains(" 0*  old vm failed"), "{dml}");
        assert!(dml.contains("!ovmm vm 0"), "{dml}");
        assert!(!dml.contains("Start begin"), "{dml}");
        assert!(!dml.contains("context failed"), "{dml}");
    }
}
