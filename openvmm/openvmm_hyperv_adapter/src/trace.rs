// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TraceLogging diagnostics for the Hyper-V management service.

use std::fmt::Display;

// Match VMMS's HyperVManagementTrace, including its non-name-derived GUID
// and Keyword::VirtualMachine. The DLL owns only its own registration.
tracelogging::define_provider!(
    VMMS,
    "Microsoft.Windows.HyperV.Management",
    id("4ddf50d0-75de-4fbe-8f08-f8936638e7a1")
);
const VIRTUAL_MACHINE: u64 = 0x40;

pub(crate) struct Registration(());

impl Registration {
    /// # Safety
    /// The shared runtime lock must serialize creation and drop of the sole
    /// registration. Drop it before allowing the host to unload the DLL.
    // UNSAFETY: ETW installs a callback into the DLL until unregister.
    #[expect(unsafe_code)]
    pub(crate) unsafe fn new() -> Self {
        // SAFETY: The caller guarantees the registration and unload ordering.
        let status = unsafe { VMMS.register() };
        if status != 0 {
            tracing::warn!(status, "could not register the VMMS ETW provider");
        }
        Self(())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        VMMS.unregister();
    }
}

// Leave room for TraceLogging metadata, the VM ID, and ETW headers even
// when a diagnostic includes a long path or an error returned by the worker.
const MAX_MESSAGE_BYTES: usize = 32 * 1024;

fn bounded(message: &str) -> &str {
    &message[..message.floor_char_boundary(MAX_MESSAGE_BYTES)]
}

macro_rules! diagnostic {
    ($name:ident, $level:ident) => {
        pub(crate) fn $name(vm_id: &str, message: impl Display) {
            tracelogging::write_event!(
                VMMS,
                "OpenVmmAdapter",
                level($level),
                keyword(VIRTUAL_MACHINE),
                str8("VmId", vm_id),
                str8("Message", bounded(&message.to_string())),
            );
        }
    };
}

diagnostic!(info, Informational);
diagnostic!(warn, Warning);
diagnostic!(error, Error);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_diagnostics_end_at_a_utf8_boundary() {
        let prefix = "a".repeat(MAX_MESSAGE_BYTES - 1);
        assert_eq!(bounded(&format!("{prefix}\u{e9}")), prefix);
    }
}
