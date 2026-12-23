// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TraceLogging diagnostics for the Hyper-V management service.

use std::fmt::Display;
use win_etw_macros::trace_logging_provider;
use win_etw_provider::EventOptions;
use win_etw_provider::Level;

// HyperVManagementTrace and Keyword::VirtualMachine in VMMS.
#[trace_logging_provider(
    name = "Microsoft.Windows.HyperV.Management",
    guid = "4ddf50d0-75de-4fbe-8f08-f8936638e7a1"
)]
trait Vmms {
    #[event(level = "info", keyword = 0x40)]
    fn OpenVmmAdapter(VmId: &str, Message: &str);
}

/// The last worker reference drops the registration before DLL unload.
pub(crate) struct VmTrace {
    pub(crate) vm_id: String,
    provider: Vmms,
}

// Leave room for TraceLogging metadata, the VM ID, and ETW headers even
// when a diagnostic includes a long path or an error returned by the worker.
const MAX_MESSAGE_BYTES: usize = 32 * 1024;

fn bounded(message: &str) -> &str {
    &message[..message.floor_char_boundary(MAX_MESSAGE_BYTES)]
}

impl VmTrace {
    pub(crate) fn new(vm_id: String) -> Self {
        let provider = Vmms::new_err().unwrap_or_else(|err| {
            tracing::warn!(?err, "could not register the VMMS ETW provider");
            Vmms::null()
        });
        Self { vm_id, provider }
    }

    fn write(&self, level: Level, message: impl Display) {
        if self.provider.OpenVmmAdapter_is_enabled(Some(level)) {
            let options = EventOptions {
                level: Some(level),
                ..Default::default()
            };
            self.provider.OpenVmmAdapter(
                Some(&options),
                &self.vm_id,
                bounded(&message.to_string()),
            );
        }
    }

    pub(crate) fn info(&self, message: impl Display) {
        self.write(Level::INFO, message);
    }

    pub(crate) fn warn(&self, message: impl Display) {
        self.write(Level::WARN, message);
    }

    pub(crate) fn error(&self, message: impl Display) {
        self.write(Level::ERROR, message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_diagnostics_end_at_a_utf8_boundary() {
        let prefix = "a".repeat(MAX_MESSAGE_BYTES - 1);
        assert_eq!(bounded(&format!("{prefix}\u{e9}")), prefix);
    }
}
