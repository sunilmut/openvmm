// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! WinDbg extension for the OpenVMM Hyper-V adapter.
//!
//! Load it into a debugger attached to vmms.exe or vmcompute.exe, or into a
//! full dump of one, and run `!ovmm help`:
//!
//! ```text
//! .load <path>\openvmm_hyperv_dbgext.dll
//! !ovmm
//! ```
//!
//! The adapter keeps its state for debuggers in passive tables, described by
//! the `openvmm_hyperv_adapter_debug` crate and exported as
//! `OPENVMM_HYPERV_DEBUG`. The extension only reads target memory; it never
//! runs code in the target, so it also works on dumps.

#![cfg(windows)]
// UNSAFETY: Exporting the DbgEng entry points and calling DbgEng and Win32
// functions.
#![expect(unsafe_code)]

mod args;
mod read;
mod render;

use args::Command;
use args::Locate;
use openvmm_hyperv_adapter_debug::ROOT_SYMBOL;
use openvmm_hyperv_adapter_debug::filetime_from_unix;
use read::Memory;
use render::Out;
use std::time::Duration;
use windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_OUTCTL_DML;
use windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_OUTCTL_THIS_CLIENT;
use windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_OUTPUT_ERROR;
use windows::Win32::System::Diagnostics::Debug::Extensions::DEBUG_OUTPUT_NORMAL;
use windows::Win32::System::Diagnostics::Debug::Extensions::IDebugClient;
use windows::Win32::System::Diagnostics::Debug::Extensions::IDebugControl2;
use windows::Win32::System::Diagnostics::Debug::Extensions::IDebugDataSpaces;
use windows::Win32::System::Diagnostics::Debug::Extensions::IDebugSymbols;
use windows::core::HRESULT;
use windows::core::Interface;
use windows::core::PCSTR;
use windows::core::Ref;

/// Most bytes passed to one `ControlledOutput` call; the engine truncates
/// longer output.
const OUTPUT_CHUNK: usize = 8 * 1024;

/// Writes `dml` to the debugger, in chunks that end at line breaks.
fn output(control: &IDebugControl2, mask: u32, dml: &str) {
    let mut rest = dml;
    while !rest.is_empty() {
        let mut end = rest.len().min(OUTPUT_CHUNK);
        if end < rest.len() {
            match rest[..end].rfind('\n') {
                Some(nl) => end = nl + 1,
                None => {
                    while !rest.is_char_boundary(end) {
                        end -= 1;
                    }
                }
            }
        }
        // The text is a printf format, and must not contain NULs.
        let mut chunk = rest[..end].replace('%', "%%").replace('\0', "");
        chunk.push('\0');
        // SAFETY: `chunk` is NUL-terminated and outlives the call.
        let _ = unsafe {
            control.ControlledOutput(
                DEBUG_OUTCTL_THIS_CLIENT | DEBUG_OUTCTL_DML,
                mask,
                PCSTR(chunk.as_ptr()),
            )
        };
        rest = &rest[end..];
    }
}

struct Target {
    data: IDebugDataSpaces,
}

impl Memory for Target {
    fn read(&self, address: u64, buf: &mut [u8]) -> Result<(), String> {
        let len = u32::try_from(buf.len()).map_err(|_| "read too large".to_owned())?;
        let mut done = 0;
        // SAFETY: `buf` is valid for `len` bytes of writes.
        unsafe {
            self.data
                .ReadVirtual(address, buf.as_mut_ptr().cast(), len, Some(&mut done))
        }
        .map_err(|err| err.message())?;
        if done != len {
            return Err(format!("only {done} of {len} bytes are readable"));
        }
        Ok(())
    }
}

fn find_root(symbols: &IDebugSymbols, locate: &Locate) -> Result<(u64, Option<String>), String> {
    match locate {
        Locate::Address(address) => Ok((*address, None)),
        Locate::Module(module) => {
            let name = format!("{module}!{ROOT_SYMBOL}\0");
            // SAFETY: `name` is NUL-terminated and outlives the call.
            unsafe { symbols.GetOffsetByName(PCSTR(name.as_ptr())) }
                .map(|address| (address, Some(module.clone())))
                .map_err(|_| {
                    format!(
                        "cannot find {module}!{ROOT_SYMBOL}. Is {module}.dll loaded (lm m {module})? \
                         Try .reload /f {module}.dll, or pass the root address with -a. The \
                         export needs no PDB, but adapters without debug tables do not have it."
                    )
                })
        }
    }
}

/// Returns the target's clock as a FILETIME: the current time when live,
/// or when the dump was written.
fn target_now(control: &IDebugControl2) -> u64 {
    // SAFETY: No pointer arguments.
    match unsafe { control.GetCurrentTimeDate() } {
        Ok(secs) if secs != 0 => filetime_from_unix(Duration::from_secs(secs.into())),
        _ => openvmm_hyperv_adapter_debug::filetime_now(),
    }
}

fn run(client: &IDebugClient, control: &IDebugControl2, args: &str) -> Result<Out, String> {
    let invocation = args::parse(args)?;
    if invocation.command == Command::Help {
        return Ok(render::help());
    }
    let symbols: IDebugSymbols = client.cast().map_err(|err| err.message())?;
    let data: IDebugDataSpaces = client.cast().map_err(|err| err.message())?;
    let (root_address, module) = find_root(&symbols, &invocation.locate)?;
    let snapshot = read::load(&Target { data }, root_address, target_now(control))?;
    Ok(match &invocation.command {
        Command::Summary { all } => render::summary(&snapshot, *all),
        Command::Vm(selector) => render::vm(&snapshot, render::select(&snapshot, selector)?),
        Command::Events(filter) => render::events(&snapshot, filter),
        Command::Diagnose => render::diag(&snapshot),
        Command::Info => render::info(&snapshot, module.as_deref()),
        Command::Help => unreachable!(),
    })
}

fn command(client: Ref<'_, IDebugClient>, args: PCSTR) -> HRESULT {
    let Ok(client) = client.ok() else {
        return windows::Win32::Foundation::E_INVALIDARG;
    };
    let control: IDebugControl2 = match client.cast() {
        Ok(control) => control,
        Err(err) => return err.code(),
    };
    let args = if args.is_null() {
        String::new()
    } else {
        // SAFETY: The engine passes a NUL-terminated string.
        String::from_utf8_lossy(unsafe { args.as_bytes() }).into_owned()
    };
    match run(client, &control, &args) {
        Ok(out) => {
            output(&control, DEBUG_OUTPUT_NORMAL, &out.into_dml());
            HRESULT(0)
        }
        Err(message) => {
            let dml = format!(
                "!ovmm: {}\n<link cmd=\"!ovmm help\">!ovmm help</link> shows usage.\n",
                render::escape(&message)
            );
            output(&control, DEBUG_OUTPUT_ERROR, &dml);
            // Report success: the message explains the problem, and an
            // error code would make the engine print a second, vaguer one.
            HRESULT(0)
        }
    }
}

/// Called by the engine when it loads the extension.
///
/// # Safety
///
/// `version` and `flags` must be valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DebugExtensionInitialize(
    version: *mut u32,
    flags: *mut u32,
) -> HRESULT {
    // SAFETY: Guaranteed by the caller.
    unsafe {
        version.write(1 << 16);
        flags.write(0);
    }
    HRESULT(0)
}

/// Called by the engine before it unloads the extension.
#[unsafe(no_mangle)]
pub extern "system" fn DebugExtensionUninitialize() {}

/// `!ovmm`: inspect the adapter. `!ovmm help` shows usage.
///
/// # Safety
///
/// Called by the engine with a valid client and argument string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn ovmm(client: Ref<'_, IDebugClient>, args: PCSTR) -> HRESULT {
    command(client, args)
}

/// `!help`: same as `!ovmm help`.
///
/// # Safety
///
/// Called by the engine with a valid client and argument string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn help(client: Ref<'_, IDebugClient>, _args: PCSTR) -> HRESULT {
    command(client, PCSTR(c"help".as_ptr().cast()))
}
