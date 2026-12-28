// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Debugger tables for `openvmm_hyperv_dbgext.dll`.
//!
//! The adapter keeps one slot per VM trace and a ring of recent diagnostics
//! in [`TABLES`], and exports [`OPENVMM_HYPERV_DEBUG`] so that the debugger
//! extension can find them in a live `vmms.exe` or a dump. The layout is
//! defined in `openvmm_hyperv_adapter_debug`.
//!
//! The tables are passive memory: they own no resources and nothing in the
//! adapter reads them, so they do not keep the host from unloading the DLL.

use crate::win32;
use openvmm_hyperv_adapter_debug::Root;
use openvmm_hyperv_adapter_debug::Slot;
use openvmm_hyperv_adapter_debug::SlotRef;
use openvmm_hyperv_adapter_debug::Tables;
use openvmm_hyperv_adapter_debug::filetime_now;
use std::fmt;
use std::sync::atomic::Ordering::Relaxed;

pub use openvmm_hyperv_adapter_debug::LEVEL_ERROR;
pub use openvmm_hyperv_adapter_debug::LEVEL_INFO;
pub use openvmm_hyperv_adapter_debug::LEVEL_WARN;
pub use openvmm_hyperv_adapter_debug::flags;
pub use openvmm_hyperv_adapter_debug::phase;

static TABLES: Tables = Tables::new();

/// Root of the debugger tables, exported by name for the debugger
/// extension.
// UNSAFETY: `no_mangle` exports the root under a fixed name. No other symbol
// in the process has that name.
#[expect(unsafe_code)]
#[unsafe(no_mangle)]
pub static OPENVMM_HYPERV_DEBUG: Root = Root::new(&TABLES);

/// Returns the current time in the tables' units.
pub fn now() -> u64 {
    filetime_now()
}

/// A VM's slot. Released for post-mortem when dropped.
pub struct DebugSlot(SlotRef<'static>);

impl DebugSlot {
    /// Claims a slot for `vm_id` in context `context`, or returns `None` if
    /// all slots are in use.
    pub fn claim(vm_id: &str, context: usize) -> Option<Self> {
        TABLES.claim_slot(vm_id, context as u64, now()).map(Self)
    }

    /// The slot.
    pub fn slot(&self) -> &'static Slot {
        self.0.slot()
    }
}

impl Drop for DebugSlot {
    fn drop(&mut self) {
        self.0.release(now());
    }
}

/// Appends a diagnostic to the ring.
pub fn record(slot: Option<&DebugSlot>, level: u32, message: fmt::Arguments<'_>) {
    TABLES.record_event(
        slot.map(|s| &s.0),
        level,
        win32::current_thread_id(),
        now(),
        message,
    );
}

/// Counts a new context.
pub fn context_created() {
    TABLES.stats.contexts_created.fetch_add(1, Relaxed);
    TABLES.stats.contexts_live.fetch_add(1, Relaxed);
}

/// Counts a dropped context.
pub fn context_dropped() {
    TABLES.stats.contexts_live.fetch_sub(1, Relaxed);
}
