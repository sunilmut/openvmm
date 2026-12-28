// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! In-memory debugger tables of the OpenVMM Hyper-V adapter.
//!
//! The adapter (`openvmm_hyperv_adapter.dll`) keeps one [`Tables`] in its
//! image and exports a [`Root`] that points to it as [`ROOT_SYMBOL`]. The
//! tables hold a slot per VM worker and a ring of recent diagnostics. The
//! debugger extension (`openvmm_hyperv_dbgext.dll`) finds the root by symbol,
//! reads the bytes out of the target process or dump, and decodes them with
//! the same types, so the adapter and the extension share one definition of
//! the layout.
//!
//! Every field is an atomic, so the adapter writes without locks and the
//! zero-initialized tables live in `.bss`. While the target runs, a reader can
//! see a slot or event that is being updated; the tables are diagnostics, not
//! state that the adapter acts on.
//!
//! Change [`VERSION`] whenever the layout changes. The extension rejects
//! tables of another version.

#![forbid(unsafe_code)]

pub mod diagnose;

use std::fmt;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Acquire;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::Ordering::Release;
use zerocopy::FromBytes;

/// Identifies a [`Root`].
pub const SIGNATURE: [u8; 8] = *b"OVMMDBG1";
/// Layout version of [`Root`] and [`Tables`].
pub const VERSION: u32 = 1;
/// Name of the exported [`Root`] in the adapter image.
pub const ROOT_SYMBOL: &str = "OPENVMM_HYPERV_DEBUG";
/// Number of worker slots.
pub const SLOT_COUNT: usize = 128;
/// Number of entries in the diagnostic ring.
pub const EVENT_COUNT: usize = 512;
/// Capacity of an operation name.
pub const OP_NAME_BYTES: usize = 32;
/// Capacity of a VM ID.
pub const VM_ID_BYTES: usize = 64;
/// Capacity of a path.
pub const PATH_BYTES: usize = 260;
/// Capacity of a diagnostic message.
pub const EVENT_TEXT_BYTES: usize = 220;

/// [`Event::level`] of an error, as in ETW.
pub const LEVEL_ERROR: u32 = 2;
/// [`Event::level`] of a warning, as in ETW.
pub const LEVEL_WARN: u32 = 3;
/// [`Event::level`] of an informational message, as in ETW.
pub const LEVEL_INFO: u32 = 4;
/// [`Event::slot`] of a diagnostic that belongs to no VM.
pub const NO_SLOT: u32 = u32::MAX;

/// Seconds between 1601-01-01, the FILETIME epoch, and 1970-01-01.
const FILETIME_UNIX_EPOCH_SECS: u64 = 11_644_473_600;

/// Returns the current time as a FILETIME: 100 ns units since 1601.
pub fn filetime_now() -> u64 {
    let since_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    filetime_from_unix(since_unix)
}

/// Converts a time since the Unix epoch to a FILETIME.
pub fn filetime_from_unix(since_unix: std::time::Duration) -> u64 {
    (FILETIME_UNIX_EPOCH_SECS + since_unix.as_secs()) * 10_000_000
        + u64::from(since_unix.subsec_nanos() / 100)
}

/// Bounded UTF-8 text. Longer values are cut at a character boundary.
#[repr(C)]
#[derive(FromBytes)]
pub struct Text<const N: usize> {
    len: AtomicU32,
    bytes: [AtomicU8; N],
}

impl<const N: usize> Text<N> {
    /// Returns empty text.
    pub const fn new() -> Self {
        Self {
            len: AtomicU32::new(0),
            bytes: [const { AtomicU8::new(0) }; N],
        }
    }

    /// Replaces the text with `value`.
    pub fn set(&self, value: &str) {
        self.set_fmt(format_args!("{value}"));
    }

    /// Replaces the text with formatted output.
    pub fn set_fmt(&self, args: fmt::Arguments<'_>) {
        self.len.store(0, Relaxed);
        let mut writer = TextWriter {
            bytes: &self.bytes,
            len: 0,
        };
        // Fails only when the text is full; keep what fit.
        let _ = fmt::write(&mut writer, args);
        self.len.store(writer.len as u32, Release);
    }

    /// Returns the text. Bytes that a concurrent write left invalid become
    /// U+FFFD.
    pub fn to_string_lossy(&self) -> String {
        let len = (self.len.load(Acquire) as usize).min(N);
        let bytes: Vec<u8> = self.bytes[..len].iter().map(|b| b.load(Relaxed)).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl<const N: usize> Default for Text<N> {
    fn default() -> Self {
        Self::new()
    }
}

struct TextWriter<'a> {
    bytes: &'a [AtomicU8],
    len: usize,
}

impl fmt::Write for TextWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.bytes.len() - self.len;
        let fits = s.len() <= room;
        let s = if fits {
            s
        } else {
            &s[..s.floor_char_boundary(room)]
        };
        for (dst, byte) in self.bytes[self.len..].iter().zip(s.bytes()) {
            dst.store(byte, Relaxed);
        }
        self.len += s.len();
        if fits { Ok(()) } else { Err(fmt::Error) }
    }
}

/// [`Slot::state`] values.
pub mod slot_state {
    /// Never used.
    pub const FREE: u32 = 0;
    /// Being reset for a new VM.
    pub const CLAIMING: u32 = 1;
    /// Owned by a live VM trace.
    pub const IN_USE: u32 = 2;
    /// Its VM trace was dropped. Kept for post-mortem until reused.
    pub const RELEASED: u32 = 3;

    /// Returns the name of `state`.
    pub fn name(state: u32) -> &'static str {
        match state {
            FREE => "free",
            CLAIMING => "claiming",
            IN_USE => "in use",
            RELEASED => "released",
            _ => "?",
        }
    }
}

/// [`Slot::phase`] values: how far the worker got.
pub mod phase {
    /// The host's configuration was accepted.
    pub const CONFIGURED: u32 = 0;
    /// `openvmm.exe` was launched and the actor started.
    pub const LAUNCHED: u32 = 1;
    /// The host destroyed the worker; teardown is in progress.
    pub const DESTROYING: u32 = 2;
    /// The actor finished tearing down the worker.
    pub const DESTROYED: u32 = 3;

    /// Returns the name of `phase`.
    pub fn name(phase: u32) -> &'static str {
        match phase {
            CONFIGURED => "configured",
            LAUNCHED => "launched",
            DESTROYING => "destroying",
            DESTROYED => "destroyed",
            _ => "?",
        }
    }
}

/// [`Slot::flags`] bits, mirroring the actor's status.
pub mod flags {
    /// The VM exists in `openvmm.exe`.
    pub const VM_CREATED: u32 = 1 << 0;
    /// `openvmm.exe` exited.
    pub const PROCESS_EXITED: u32 = 1 << 1;
    /// The guest halted.
    pub const HALTED: u32 = 1 << 2;
    /// A host-requested stop is in progress or finished.
    pub const EXPECTED_STOP: u32 = 1 << 3;
    /// Destroy must send `TeardownVM`.
    pub const NEEDS_TEARDOWN: u32 = 1 << 4;
    /// The actor still accepts cancel and destroy requests.
    pub const CONTROL_OPEN: u32 = 1 << 5;
    /// [`Slot::exit_code`](super::Slot::exit_code) is valid.
    pub const EXIT_CODE: u32 = 1 << 6;
    /// The integration component fields are valid.
    pub const IC_VALID: u32 = 1 << 7;
    /// The KVP integration component is connected.
    pub const KVP_CONNECTED: u32 = 1 << 8;
    /// The shutdown integration component is connected.
    pub const SHUTDOWN_CONNECTED: u32 = 1 << 9;

    /// Flag names, in bit order.
    pub const NAMES: [(u32, &str); 10] = [
        (VM_CREATED, "vm_created"),
        (PROCESS_EXITED, "process_exited"),
        (HALTED, "halted"),
        (EXPECTED_STOP, "expected_stop"),
        (NEEDS_TEARDOWN, "needs_teardown"),
        (CONTROL_OPEN, "control_open"),
        (EXIT_CODE, "exit_code"),
        (IC_VALID, "ic_valid"),
        (KVP_CONNECTED, "kvp_connected"),
        (SHUTDOWN_CONNECTED, "shutdown_connected"),
    ];

    /// Returns the names of the bits set in `bits`, separated by `|`.
    pub fn describe(bits: u32) -> String {
        let names: Vec<&str> = NAMES
            .iter()
            .filter(|(bit, _)| bits & bit != 0)
            .map(|&(_, name)| name)
            .collect();
        if names.is_empty() {
            "none".to_owned()
        } else {
            names.join("|")
        }
    }
}

/// Names of the heartbeat status codes in [`Slot::heartbeat`].
pub const HEARTBEAT_NAMES: [&str; 4] = ["Disconnected", "NoContact", "Ok", "LostCommunication"];
/// Names of the guest application states in [`Slot::app_state`].
pub const APP_STATE_NAMES: [&str; 3] = ["Unknown", "Healthy", "Critical"];

/// One VM worker.
#[repr(C)]
#[derive(FromBytes)]
pub struct Slot {
    /// A [`slot_state`] value.
    pub state: AtomicU32,
    /// Incremented each time the slot is claimed.
    pub generation: AtomicU32,
    /// A [`phase`] value.
    pub phase: AtomicU32,
    /// [`flags`] bits.
    pub flags: AtomicU32,
    /// FILETIME when the slot was claimed.
    pub created: AtomicU64,
    /// FILETIME when the slot was released, or 0.
    pub released: AtomicU64,
    /// FILETIME when [`Slot::phase`] last changed.
    pub phase_since: AtomicU64,
    /// Address of the adapter context.
    pub context: AtomicU64,
    /// Worker handle returned to the host, or 0.
    pub handle: AtomicU64,
    /// Process ID of `openvmm.exe`, or 0.
    pub pid: AtomicU32,
    /// Exit code of `openvmm.exe`, valid with [`flags::EXIT_CODE`].
    pub exit_code: AtomicU32,
    /// Operations the host submitted.
    pub ops_submitted: AtomicU64,
    /// Operations that completed successfully.
    pub ops_succeeded: AtomicU64,
    /// Operations that failed, were rejected, or were aborted.
    pub ops_failed: AtomicU64,
    /// ID of the operation in flight, or 0.
    pub in_flight_id: AtomicU64,
    /// FILETIME when the operation in flight began.
    pub in_flight_since: AtomicU64,
    /// Timeout of the operation in flight, in milliseconds.
    pub in_flight_timeout_ms: AtomicU64,
    /// ID of the last completed operation, or 0.
    pub last_op_id: AtomicU64,
    /// FILETIME when the last operation completed.
    pub last_op_done: AtomicU64,
    /// HRESULT of the last completed operation.
    pub last_op_hr: AtomicU32,
    /// Guest resets that the actor observed.
    pub guest_resets: AtomicU32,
    /// Generation of the last integration component status.
    pub ic_generation: AtomicU64,
    /// Index into [`HEARTBEAT_NAMES`].
    pub heartbeat: AtomicU32,
    /// Index into [`APP_STATE_NAMES`].
    pub app_state: AtomicU32,
    /// Sequence numbers the actor assigned to completions and events.
    pub sequence: AtomicU64,
    /// Name of the operation in flight.
    pub in_flight_op: Text<OP_NAME_BYTES>,
    /// Name of the last completed operation.
    pub last_op: Text<OP_NAME_BYTES>,
    /// The host's VM ID.
    pub vm_id: Text<VM_ID_BYTES>,
    /// `openvmm.exe` TTRPC socket.
    pub socket_path: Text<PATH_BYTES>,
    /// `openvmm.exe` log file.
    pub worker_log: Text<PATH_BYTES>,
}

impl Slot {
    /// Returns a free slot.
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(slot_state::FREE),
            generation: AtomicU32::new(0),
            phase: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            created: AtomicU64::new(0),
            released: AtomicU64::new(0),
            phase_since: AtomicU64::new(0),
            context: AtomicU64::new(0),
            handle: AtomicU64::new(0),
            pid: AtomicU32::new(0),
            exit_code: AtomicU32::new(0),
            ops_submitted: AtomicU64::new(0),
            ops_succeeded: AtomicU64::new(0),
            ops_failed: AtomicU64::new(0),
            in_flight_id: AtomicU64::new(0),
            in_flight_since: AtomicU64::new(0),
            in_flight_timeout_ms: AtomicU64::new(0),
            last_op_id: AtomicU64::new(0),
            last_op_done: AtomicU64::new(0),
            last_op_hr: AtomicU32::new(0),
            guest_resets: AtomicU32::new(0),
            ic_generation: AtomicU64::new(0),
            heartbeat: AtomicU32::new(0),
            app_state: AtomicU32::new(0),
            sequence: AtomicU64::new(0),
            in_flight_op: Text::new(),
            last_op: Text::new(),
            vm_id: Text::new(),
            socket_path: Text::new(),
            worker_log: Text::new(),
        }
    }

    fn reset(&self) {
        for field in [&self.phase, &self.flags, &self.pid, &self.exit_code] {
            field.store(0, Relaxed);
        }
        for field in [&self.last_op_hr, &self.guest_resets, &self.heartbeat] {
            field.store(0, Relaxed);
        }
        self.app_state.store(0, Relaxed);
        for field in [
            &self.created,
            &self.released,
            &self.phase_since,
            &self.context,
            &self.handle,
            &self.ops_submitted,
            &self.ops_succeeded,
            &self.ops_failed,
            &self.in_flight_id,
            &self.in_flight_since,
            &self.in_flight_timeout_ms,
            &self.last_op_id,
            &self.last_op_done,
            &self.ic_generation,
            &self.sequence,
        ] {
            field.store(0, Relaxed);
        }
        for text in [&self.in_flight_op, &self.last_op] {
            text.set("");
        }
        self.vm_id.set("");
        for text in [&self.socket_path, &self.worker_log] {
            text.set("");
        }
    }

    /// Moves the slot to [`phase`] value `phase` at `now`.
    pub fn set_phase(&self, phase: u32, now: u64) {
        self.phase_since.store(now, Relaxed);
        self.phase.store(phase, Relaxed);
    }

    /// Records that operation `op_id` began at `now`.
    pub fn begin_op(&self, op_id: u64, name: &str, now: u64, timeout_ms: u64) {
        self.in_flight_id.store(0, Relaxed);
        self.in_flight_op.set(name);
        self.in_flight_since.store(now, Relaxed);
        self.in_flight_timeout_ms.store(timeout_ms, Relaxed);
        self.in_flight_id.store(op_id, Release);
    }

    /// Records that operation `op_id` finished with `hr` at `now`. An
    /// operation that never began, because it was cancelled or rejected,
    /// finishes too.
    pub fn end_op(&self, op_id: u64, name: &str, hr: i32, now: u64) {
        if self.in_flight_id.load(Relaxed) == op_id {
            self.in_flight_id.store(0, Release);
        }
        self.last_op_id.store(0, Relaxed);
        self.last_op.set(name);
        self.last_op_hr.store(hr as u32, Relaxed);
        self.last_op_done.store(now, Relaxed);
        self.last_op_id.store(op_id, Release);
        if hr < 0 {
            self.ops_failed.fetch_add(1, Relaxed);
        } else {
            self.ops_succeeded.fetch_add(1, Relaxed);
        }
    }

    /// Reads the slot into plain values.
    pub fn snapshot(&self, index: u32) -> SlotSnapshot {
        SlotSnapshot {
            index,
            state: self.state.load(Acquire),
            generation: self.generation.load(Relaxed),
            phase: self.phase.load(Relaxed),
            flags: self.flags.load(Relaxed),
            created: self.created.load(Relaxed),
            released: self.released.load(Relaxed),
            phase_since: self.phase_since.load(Relaxed),
            context: self.context.load(Relaxed),
            handle: self.handle.load(Relaxed),
            pid: self.pid.load(Relaxed),
            exit_code: self.exit_code.load(Relaxed),
            ops_submitted: self.ops_submitted.load(Relaxed),
            ops_succeeded: self.ops_succeeded.load(Relaxed),
            ops_failed: self.ops_failed.load(Relaxed),
            in_flight_id: self.in_flight_id.load(Acquire),
            in_flight_op: self.in_flight_op.to_string_lossy(),
            in_flight_since: self.in_flight_since.load(Relaxed),
            in_flight_timeout_ms: self.in_flight_timeout_ms.load(Relaxed),
            last_op_id: self.last_op_id.load(Acquire),
            last_op: self.last_op.to_string_lossy(),
            last_op_done: self.last_op_done.load(Relaxed),
            last_op_hr: self.last_op_hr.load(Relaxed),
            guest_resets: self.guest_resets.load(Relaxed),
            ic_generation: self.ic_generation.load(Relaxed),
            heartbeat: self.heartbeat.load(Relaxed),
            app_state: self.app_state.load(Relaxed),
            sequence: self.sequence.load(Relaxed),
            vm_id: self.vm_id.to_string_lossy(),
            socket_path: self.socket_path.to_string_lossy(),
            worker_log: self.worker_log.to_string_lossy(),
        }
    }
}

impl Default for Slot {
    fn default() -> Self {
        Self::new()
    }
}

/// Plain copy of a [`Slot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[expect(missing_docs)] // Same meaning as the `Slot` fields.
pub struct SlotSnapshot {
    pub index: u32,
    pub state: u32,
    pub generation: u32,
    pub phase: u32,
    pub flags: u32,
    pub created: u64,
    pub released: u64,
    pub phase_since: u64,
    pub context: u64,
    pub handle: u64,
    pub pid: u32,
    pub exit_code: u32,
    pub ops_submitted: u64,
    pub ops_succeeded: u64,
    pub ops_failed: u64,
    pub in_flight_id: u64,
    pub in_flight_op: String,
    pub in_flight_since: u64,
    pub in_flight_timeout_ms: u64,
    pub last_op_id: u64,
    pub last_op: String,
    pub last_op_done: u64,
    pub last_op_hr: u32,
    pub guest_resets: u32,
    pub ic_generation: u64,
    pub heartbeat: u32,
    pub app_state: u32,
    pub sequence: u64,
    pub vm_id: String,
    pub socket_path: String,
    pub worker_log: String,
}

impl SlotSnapshot {
    /// Returns whether the slot holds a VM, live or released.
    pub fn is_used(&self) -> bool {
        matches!(self.state, slot_state::IN_USE | slot_state::RELEASED)
    }

    /// Returns whether `flag` is set.
    pub fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }
}

/// A slot claimed by one VM trace.
#[derive(Clone, Copy)]
pub struct SlotRef<'a> {
    index: u32,
    generation: u32,
    slot: &'a Slot,
}

impl<'a> SlotRef<'a> {
    /// Index of the slot in [`Tables::slots`].
    pub fn index(&self) -> u32 {
        self.index
    }

    /// Generation the slot had when claimed.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// The slot.
    pub fn slot(&self) -> &'a Slot {
        self.slot
    }

    /// Marks the slot released at `now`. Its contents stay for post-mortem
    /// until a new VM claims it.
    pub fn release(&self, now: u64) {
        self.slot.released.store(now, Relaxed);
        self.slot.state.store(slot_state::RELEASED, Release);
    }
}

/// One diagnostic message.
#[repr(C)]
#[derive(FromBytes)]
pub struct Event {
    /// Sequence number plus one, or 0 while the entry is unused or being
    /// written.
    pub seq: AtomicU64,
    /// FILETIME when the message was written.
    pub time: AtomicU64,
    /// Writing thread.
    pub thread_id: AtomicU32,
    /// A `LEVEL_*` value.
    pub level: AtomicU32,
    /// Slot of the VM, or [`NO_SLOT`].
    pub slot: AtomicU32,
    /// Generation of the slot when the message was written.
    pub generation: AtomicU32,
    /// The message.
    pub text: Text<EVENT_TEXT_BYTES>,
}

impl Event {
    /// Returns an unused entry.
    pub const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            time: AtomicU64::new(0),
            thread_id: AtomicU32::new(0),
            level: AtomicU32::new(0),
            slot: AtomicU32::new(0),
            generation: AtomicU32::new(0),
            text: Text::new(),
        }
    }

    /// Reads the entry, or returns `None` if it is unused or being written.
    pub fn snapshot(&self) -> Option<EventSnapshot> {
        let seq = self.seq.load(Acquire).checked_sub(1)?;
        Some(EventSnapshot {
            seq,
            time: self.time.load(Relaxed),
            thread_id: self.thread_id.load(Relaxed),
            level: self.level.load(Relaxed),
            slot: self.slot.load(Relaxed),
            generation: self.generation.load(Relaxed),
            text: self.text.to_string_lossy(),
        })
    }
}

impl Default for Event {
    fn default() -> Self {
        Self::new()
    }
}

/// Plain copy of an [`Event`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(missing_docs)] // Same meaning as the `Event` fields.
pub struct EventSnapshot {
    pub seq: u64,
    pub time: u64,
    pub thread_id: u32,
    pub level: u32,
    pub slot: u32,
    pub generation: u32,
    pub text: String,
}

impl EventSnapshot {
    /// Returns the name of the event's level.
    pub fn level_name(&self) -> &'static str {
        match self.level {
            LEVEL_ERROR => "ERROR",
            LEVEL_WARN => "WARN",
            LEVEL_INFO => "INFO",
            _ => "?",
        }
    }
}

/// Process-wide counters.
#[repr(C)]
#[derive(FromBytes)]
pub struct Stats {
    /// Sequence number of the next diagnostic.
    pub next_event: AtomicU64,
    /// Contexts the host created.
    pub contexts_created: AtomicU64,
    /// Contexts that still exist.
    pub contexts_live: AtomicU64,
    /// Slots claimed.
    pub slots_claimed: AtomicU64,
    /// VMs that got no slot because every slot was in use.
    pub slots_exhausted: AtomicU64,
}

impl Stats {
    /// Returns zeroed counters.
    pub const fn new() -> Self {
        Self {
            next_event: AtomicU64::new(0),
            contexts_created: AtomicU64::new(0),
            contexts_live: AtomicU64::new(0),
            slots_claimed: AtomicU64::new(0),
            slots_exhausted: AtomicU64::new(0),
        }
    }

    /// Reads the counters into plain values.
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            next_event: self.next_event.load(Relaxed),
            contexts_created: self.contexts_created.load(Relaxed),
            contexts_live: self.contexts_live.load(Relaxed),
            slots_claimed: self.slots_claimed.load(Relaxed),
            slots_exhausted: self.slots_exhausted.load(Relaxed),
        }
    }
}

impl Default for Stats {
    fn default() -> Self {
        Self::new()
    }
}

/// Plain copy of [`Stats`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[expect(missing_docs)] // Same meaning as the `Stats` fields.
pub struct StatsSnapshot {
    pub next_event: u64,
    pub contexts_created: u64,
    pub contexts_live: u64,
    pub slots_claimed: u64,
    pub slots_exhausted: u64,
}

/// All debugger state of one adapter image.
#[repr(C)]
#[derive(FromBytes)]
pub struct Tables {
    /// Counters.
    pub stats: Stats,
    /// One slot per VM.
    pub slots: [Slot; SLOT_COUNT],
    /// Ring of recent diagnostics, indexed by sequence number modulo
    /// [`EVENT_COUNT`].
    pub events: [Event; EVENT_COUNT],
}

impl Tables {
    /// Returns empty tables.
    pub const fn new() -> Self {
        Self {
            stats: Stats::new(),
            slots: [const { Slot::new() }; SLOT_COUNT],
            events: [const { Event::new() }; EVENT_COUNT],
        }
    }

    /// Claims a slot for `vm_id` at `now`. Prefers a never-used slot, then
    /// the slot released longest ago, so recent VMs stay visible after they
    /// are gone. Returns `None` if every slot is in use.
    pub fn claim_slot(&self, vm_id: &str, context: u64, now: u64) -> Option<SlotRef<'_>> {
        let claimed = self.claim_free().or_else(|| self.claim_oldest_released());
        let Some((index, slot)) = claimed else {
            self.stats.slots_exhausted.fetch_add(1, Relaxed);
            return None;
        };
        slot.reset();
        let generation = slot.generation.fetch_add(1, Relaxed).wrapping_add(1);
        slot.vm_id.set(vm_id);
        slot.context.store(context, Relaxed);
        slot.created.store(now, Relaxed);
        slot.phase_since.store(now, Relaxed);
        slot.state.store(slot_state::IN_USE, Release);
        self.stats.slots_claimed.fetch_add(1, Relaxed);
        Some(SlotRef {
            index: index as u32,
            generation,
            slot,
        })
    }

    fn claim_free(&self) -> Option<(usize, &Slot)> {
        self.slots.iter().enumerate().find(|(_, slot)| {
            slot.state
                .compare_exchange(slot_state::FREE, slot_state::CLAIMING, Acquire, Relaxed)
                .is_ok()
        })
    }

    fn claim_oldest_released(&self) -> Option<(usize, &Slot)> {
        loop {
            let (index, slot) = self
                .slots
                .iter()
                .enumerate()
                .filter(|(_, slot)| slot.state.load(Relaxed) == slot_state::RELEASED)
                .min_by_key(|(_, slot)| slot.released.load(Relaxed))?;
            if slot
                .state
                .compare_exchange(slot_state::RELEASED, slot_state::CLAIMING, Acquire, Relaxed)
                .is_ok()
            {
                return Some((index, slot));
            }
        }
    }

    /// Appends a diagnostic to the ring, overwriting the oldest.
    pub fn record_event(
        &self,
        slot: Option<&SlotRef<'_>>,
        level: u32,
        thread_id: u32,
        now: u64,
        message: fmt::Arguments<'_>,
    ) {
        let seq = self.stats.next_event.fetch_add(1, Relaxed);
        let event = &self.events[(seq % EVENT_COUNT as u64) as usize];
        event.seq.store(0, Relaxed);
        event.time.store(now, Relaxed);
        event.thread_id.store(thread_id, Relaxed);
        event.level.store(level, Relaxed);
        event.slot.store(slot.map_or(NO_SLOT, |s| s.index), Relaxed);
        event
            .generation
            .store(slot.map_or(0, |s| s.generation), Relaxed);
        event.text.set_fmt(message);
        event.seq.store(seq + 1, Release);
    }

    /// Returns the diagnostics in the ring, oldest first.
    pub fn events_in_order(&self) -> Vec<EventSnapshot> {
        let mut events: Vec<_> = self.events.iter().filter_map(Event::snapshot).collect();
        events.sort_by_key(|e| e.seq);
        events
    }
}

impl Default for Tables {
    fn default() -> Self {
        Self::new()
    }
}

/// Header that the adapter exports as [`ROOT_SYMBOL`].
#[repr(C)]
pub struct Root {
    /// [`SIGNATURE`].
    pub signature: [u8; 8],
    /// [`VERSION`].
    pub version: u32,
    /// [`SLOT_COUNT`].
    pub slot_count: u32,
    /// Size of a [`Slot`].
    pub slot_size: u32,
    /// [`EVENT_COUNT`].
    pub event_count: u32,
    /// Size of an [`Event`].
    pub event_size: u32,
    /// Size of [`Tables`].
    pub tables_size: u32,
    /// The tables.
    pub tables: &'static Tables,
}

impl Root {
    /// Returns a root that describes `tables`.
    pub const fn new(tables: &'static Tables) -> Self {
        Self {
            signature: SIGNATURE,
            version: VERSION,
            slot_count: SLOT_COUNT as u32,
            slot_size: size_of::<Slot>() as u32,
            event_count: EVENT_COUNT as u32,
            event_size: size_of::<Event>() as u32,
            tables_size: size_of::<Tables>() as u32,
            tables,
        }
    }
}

/// A [`Root`] as read out of a 64-bit target.
#[repr(C)]
#[derive(FromBytes, Debug)]
#[expect(missing_docs)] // Same meaning as the `Root` fields.
pub struct RootImage {
    pub signature: [u8; 8],
    pub version: u32,
    pub slot_count: u32,
    pub slot_size: u32,
    pub event_count: u32,
    pub event_size: u32,
    pub tables_size: u32,
    pub tables: u64,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<Root>() == size_of::<RootImage>());
    assert!(std::mem::offset_of!(Root, tables) == std::mem::offset_of!(RootImage, tables));
};

/// Why a [`RootImage`] does not describe tables of this layout.
#[derive(Debug, PartialEq, Eq)]
pub enum LayoutMismatch {
    /// The signature is wrong; the address is not a root.
    Signature,
    /// The adapter uses another layout version.
    Version(u32),
    /// The sizes differ, although the version matches.
    Size,
}

impl fmt::Display for LayoutMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signature => write!(f, "no {} signature", String::from_utf8_lossy(&SIGNATURE)),
            Self::Version(v) => write!(
                f,
                "the adapter has debug layout version {v}, this extension reads version {VERSION}"
            ),
            Self::Size => write!(f, "the adapter's table sizes do not match this extension"),
        }
    }
}

impl RootImage {
    /// Checks that the root describes tables that this crate can decode.
    pub fn validate(&self) -> Result<(), LayoutMismatch> {
        if self.signature != SIGNATURE {
            return Err(LayoutMismatch::Signature);
        }
        if self.version != VERSION {
            return Err(LayoutMismatch::Version(self.version));
        }
        let expected = (
            SLOT_COUNT as u32,
            size_of::<Slot>() as u32,
            EVENT_COUNT as u32,
            size_of::<Event>() as u32,
            size_of::<Tables>() as u32,
        );
        let actual = (
            self.slot_count,
            self.slot_size,
            self.event_count,
            self.event_size,
            self.tables_size,
        );
        if actual != expected {
            return Err(LayoutMismatch::Size);
        }
        Ok(())
    }

    /// Address of slot `index`.
    pub fn slot_address(&self, index: usize) -> u64 {
        self.tables + (std::mem::offset_of!(Tables, slots) + index * size_of::<Slot>()) as u64
    }

    /// Address of ring entry `index`.
    pub fn event_address(&self, index: usize) -> u64 {
        self.tables + (std::mem::offset_of!(Tables, events) + index * size_of::<Event>()) as u64
    }

    /// Address of the counters.
    pub fn stats_address(&self) -> u64 {
        self.tables + std::mem::offset_of!(Tables, stats) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    fn tables() -> Box<Tables> {
        Box::new(Tables::new())
    }

    // Test: Write text longer than its capacity, ending in a multibyte
    // character that straddles the limit.
    // Expected: The text is cut before that character.
    #[test]
    fn text_truncates_at_char_boundary() {
        let text = Text::<4>::new();
        text.set("abc\u{e9}");
        assert_eq!(text.to_string_lossy(), "abc");
        text.set("xy");
        assert_eq!(text.to_string_lossy(), "xy");
    }

    // Test: Claim more slots than exist, then release two at different
    // times and claim again.
    // Expected: The extra claim fails and is counted. The next claim reuses
    // the slot released first, with a new generation and reset contents.
    #[test]
    fn claim_reuses_oldest_released_slot() {
        let tables = tables();
        let slots: Vec<_> = (0..SLOT_COUNT)
            .map(|i| tables.claim_slot(&format!("vm{i}"), 0, 10).unwrap())
            .collect();
        assert!(tables.claim_slot("extra", 0, 10).is_none());
        assert_eq!(tables.stats.snapshot().slots_exhausted, 1);

        slots[0].slot().pid.store(42, Relaxed);
        slots[7].release(200);
        slots[0].release(300);
        let reused = tables.claim_slot("new", 0, 400).unwrap();
        assert_eq!(reused.index(), 7);
        assert_eq!(reused.generation(), 2);
        let snap = reused.slot().snapshot(7);
        assert_eq!(snap.state, slot_state::IN_USE);
        assert_eq!(snap.vm_id, "new");
        assert_eq!(snap.released, 0);

        let next = tables.claim_slot("newer", 0, 500).unwrap();
        assert_eq!(next.index(), 0);
        assert_eq!(next.slot().snapshot(0).pid, 0);
    }

    // Test: Begin an operation, then end it; end an operation that never
    // began.
    // Expected: In-flight state clears only for the matching ID, and
    // success and failure are counted by HRESULT sign.
    #[test]
    fn op_tracking() {
        let tables = tables();
        let slot = tables.claim_slot("vm", 0, 1).unwrap();
        let s = slot.slot();
        s.begin_op(3, "Start", 100, 65_000);
        let snap = s.snapshot(0);
        assert_eq!(
            (snap.in_flight_id, snap.in_flight_op.as_str()),
            (3, "Start")
        );

        s.end_op(2, "Pause", 0x8000_4004_u32 as i32, 150);
        assert_eq!(s.snapshot(0).in_flight_id, 3);
        s.end_op(3, "Start", 0, 200);
        let snap = s.snapshot(0);
        assert_eq!(snap.in_flight_id, 0);
        assert_eq!((snap.last_op_id, snap.last_op.as_str()), (3, "Start"));
        assert_eq!((snap.ops_succeeded, snap.ops_failed), (1, 1));
    }

    // Test: Write more diagnostics than the ring holds.
    // Expected: Only the newest `EVENT_COUNT` remain, oldest first, with
    // their slot and generation.
    #[test]
    fn ring_keeps_newest_events() {
        let tables = tables();
        let slot = tables.claim_slot("vm", 0, 1).unwrap();
        for i in 0..EVENT_COUNT + 5 {
            tables.record_event(
                (i % 2 == 0).then_some(&slot),
                LEVEL_INFO,
                7,
                i as u64,
                format_args!("message {i}"),
            );
        }
        let events = tables.events_in_order();
        assert_eq!(events.len(), EVENT_COUNT);
        assert_eq!(events[0].seq, 5);
        assert_eq!(events[0].text, "message 5");
        assert_eq!(events[0].slot, NO_SLOT);
        assert_eq!(events[1].slot, slot.index());
        assert_eq!(events[1].generation, slot.generation());
        assert_eq!(events.last().unwrap().seq, (EVENT_COUNT + 4) as u64);
    }

    // Test: Decode a root read from a target, and corrupt its signature,
    // version, and sizes.
    // Expected: Only the matching root validates; the addresses follow the
    // `Tables` layout.
    #[test]
    fn root_image_validation() {
        static TABLES: Tables = Tables::new();
        let root = Root::new(&TABLES);
        let mut image = RootImage {
            signature: root.signature,
            version: root.version,
            slot_count: root.slot_count,
            slot_size: root.slot_size,
            event_count: root.event_count,
            event_size: root.event_size,
            tables_size: root.tables_size,
            tables: 0x1000,
        };
        assert_eq!(image.validate(), Ok(()));
        assert_eq!(
            image.slot_address(1) - image.slot_address(0),
            size_of::<Slot>() as u64
        );
        assert!(image.event_address(0) >= image.slot_address(SLOT_COUNT));
        image.slot_size += 8;
        assert_eq!(image.validate(), Err(LayoutMismatch::Size));
        image.version = 9;
        assert_eq!(image.validate(), Err(LayoutMismatch::Version(9)));
        image.signature[0] = 0;
        assert_eq!(image.validate(), Err(LayoutMismatch::Signature));
    }

    // Test: Decode a slot from raw bytes, the way the extension does.
    // Expected: Zeroed bytes decode to a free slot.
    #[test]
    fn slot_decodes_from_bytes() {
        let bytes = vec![0u8; size_of::<Slot>()];
        let slot = Slot::read_from_bytes(&bytes).unwrap();
        assert_eq!(slot.snapshot(0), Slot::new().snapshot(0));
    }
}
