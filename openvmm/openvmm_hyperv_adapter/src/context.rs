// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! State of one adapter context.
//!
//! `createContext` returns an [`Adapter`] to the host as an opaque
//! `OpenVmmHyperVContext`. Every worker, trace, and runtime thread created
//! from the context holds a reference to it. The adapter keeps no global state
//! of its own, so once `closeContext` succeeds for every context, the host can
//! unload the DLL.

use crate::magic::HandleKind;
use crate::magic::HandleMagic;
use crate::runtime::RuntimeTracker;
use crate::trace::HostEtw;
use crate::trace::HostProvider;
use crate::trace::VmTrace;
use std::sync::Arc;

/// State shared by every worker created from one context.
///
/// `#[repr(C)]` keeps `magic` at offset 0 of the context handle.
#[repr(C)]
pub(crate) struct Adapter {
    /// Checked on each host call that takes the context handle.
    pub(crate) magic: HandleMagic,
    /// The host's ETW provider, registered for this context.
    pub(crate) etw: HostEtw,
    /// The context's runtime threads.
    pub(crate) runtime: RuntimeTracker,
}

impl Adapter {
    pub(crate) fn new(host: &HostProvider) -> Arc<Self> {
        Arc::new(Self {
            magic: HandleMagic::new(HandleKind::Context),
            etw: HostEtw::new(host),
            runtime: RuntimeTracker::default(),
        })
    }

    /// Returns a trace for events that belong to no VM. Their `VmId` is
    /// empty.
    pub(crate) fn trace(self: &Arc<Self>) -> VmTrace {
        VmTrace::new(Arc::clone(self), String::new())
    }
}

/// Returns a new context that writes to the test provider.
#[cfg(test)]
pub(crate) fn test_context() -> Arc<Adapter> {
    Adapter::new(&crate::trace::test_host_provider())
}

/// Returns a trace for `vm_id` in a new test context.
#[cfg(test)]
pub(crate) fn test_trace(vm_id: &str) -> Arc<VmTrace> {
    Arc::new(VmTrace::new(test_context(), vm_id.to_owned()))
}
