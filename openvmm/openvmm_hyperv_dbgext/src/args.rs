// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Parses `!ovmm` arguments.

use openvmm_hyperv_adapter_debug::LEVEL_ERROR;
use openvmm_hyperv_adapter_debug::LEVEL_INFO;
use openvmm_hyperv_adapter_debug::LEVEL_WARN;

/// Module that exports the root when `-m` is not given.
pub const DEFAULT_MODULE: &str = "openvmm_hyperv_adapter";

/// Events shown when `-n` is not given.
pub const DEFAULT_EVENT_COUNT: usize = 50;

/// How to find the debugger tables.
#[derive(Debug, PartialEq, Eq)]
pub enum Locate {
    /// Look up the root in this module's symbols.
    Module(String),
    /// The root is at this address.
    Address(u64),
}

/// Which VM `!ovmm vm` shows.
#[derive(Debug, PartialEq, Eq)]
pub enum VmSelector {
    /// Slot index.
    Index(u32),
    /// `openvmm.exe` process ID, written `pid:N`.
    Pid(u32),
    /// Full or leading part of the VM ID.
    VmId(String),
}

/// What `!ovmm events` shows.
#[derive(Debug, PartialEq, Eq)]
pub struct EventFilter {
    /// Most recent events to show.
    pub count: usize,
    /// Only events of this slot.
    pub slot: Option<u32>,
    /// Only events at this level or more severe.
    pub max_level: u32,
    /// Only events whose text contains this, ignoring case.
    pub grep: Option<String>,
}

/// A parsed command.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// Overview, VM table, and findings.
    Summary {
        /// Include released slots.
        all: bool,
    },
    /// Details of one VM.
    Vm(VmSelector),
    /// Diagnostic ring.
    Events(EventFilter),
    /// Findings only.
    Diagnose,
    /// Root address and layout.
    Info,
    /// Usage.
    Help,
}

/// A parsed command line.
#[derive(Debug, PartialEq, Eq)]
pub struct Invocation {
    /// How to find the tables.
    pub locate: Locate,
    /// What to do.
    pub command: Command,
}

/// Parses a number, decimal unless it starts with `0x`.
fn parse_u64(text: &str) -> Option<u64> {
    let text = text.replace('`', "");
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Parses an address, which is hexadecimal as in the debugger.
fn parse_address(text: &str) -> Option<u64> {
    let text = text.replace('`', "");
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(&text);
    u64::from_str_radix(hex, 16).ok()
}

fn parse_level(text: &str) -> Option<u32> {
    match text.to_ascii_lowercase().as_str() {
        "error" | "e" => Some(LEVEL_ERROR),
        "warn" | "warning" | "w" => Some(LEVEL_WARN),
        "info" | "i" => Some(LEVEL_INFO),
        _ => None,
    }
}

/// Parses the arguments of `!ovmm`.
pub fn parse(args: &str) -> Result<Invocation, String> {
    let mut words = args.split_whitespace().peekable();
    let mut locate = Locate::Module(DEFAULT_MODULE.to_owned());
    let mut rest = Vec::new();
    while let Some(word) = words.next() {
        match word {
            "-m" => {
                let module = words.next().ok_or("-m needs a module name")?;
                locate = Locate::Module(module.to_owned());
            }
            "-a" => {
                let text = words.next().ok_or("-a needs an address")?;
                let address = parse_address(text).ok_or_else(|| format!("bad address '{text}'"))?;
                locate = Locate::Address(address);
            }
            _ => rest.push(word),
        }
    }

    let mut rest = rest.into_iter();
    let command = match rest.next().unwrap_or("summary") {
        "summary" | "s" | "-all" => {
            let mut all = args.split_whitespace().any(|w| w == "-all");
            for word in rest.by_ref() {
                match word {
                    "-all" => all = true,
                    _ => return Err(format!("unknown summary option '{word}'")),
                }
            }
            Command::Summary { all }
        }
        "vm" => {
            let which = rest
                .next()
                .ok_or("vm needs a slot index, pid:N, or VM ID")?;
            let selector = if let Some(pid) = which.strip_prefix("pid:") {
                VmSelector::Pid(
                    parse_u64(pid)
                        .and_then(|p| p.try_into().ok())
                        .ok_or_else(|| format!("bad process ID '{pid}'"))?,
                )
            } else if let Some(index) = which.parse().ok().filter(|_| which.len() <= 3) {
                VmSelector::Index(index)
            } else {
                VmSelector::VmId(which.to_owned())
            };
            Command::Vm(selector)
        }
        "events" | "e" | "log" => {
            let mut filter = EventFilter {
                count: DEFAULT_EVENT_COUNT,
                slot: None,
                max_level: LEVEL_INFO,
                grep: None,
            };
            while let Some(word) = rest.next() {
                let mut value = |name: &str| {
                    rest.next()
                        .ok_or_else(|| format!("{word} needs {name}"))
                        .map(str::to_owned)
                };
                match word {
                    "-n" => {
                        let text = value("a count")?;
                        filter.count =
                            parse_u64(&text).ok_or_else(|| format!("bad count '{text}'"))? as usize;
                    }
                    "-all" => filter.count = usize::MAX,
                    "-vm" => {
                        let text = value("a slot index")?;
                        filter.slot = Some(
                            parse_u64(&text)
                                .and_then(|s| s.try_into().ok())
                                .ok_or_else(|| format!("bad slot index '{text}'"))?,
                        );
                    }
                    "-level" => {
                        let text = value("error, warn, or info")?;
                        filter.max_level =
                            parse_level(&text).ok_or_else(|| format!("bad level '{text}'"))?;
                    }
                    "-grep" => filter.grep = Some(value("text")?),
                    _ => return Err(format!("unknown events option '{word}'")),
                }
            }
            Command::Events(filter)
        }
        "diag" | "d" | "diagnose" => Command::Diagnose,
        "info" => Command::Info,
        "help" | "-?" | "/?" | "-h" | "?" => Command::Help,
        other => return Err(format!("unknown command '{other}'")),
    };
    if let Some(extra) = rest.next() {
        return Err(format!("unexpected argument '{extra}'"));
    }
    Ok(Invocation { locate, command })
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    fn command(args: &str) -> Command {
        parse(args).unwrap().command
    }

    // Test: No arguments, and the summary with `-all`.
    // Expected: A summary of live VMs found through the default module, and
    // one that includes released slots.
    #[test]
    fn default_is_summary() {
        assert_eq!(
            parse("").unwrap(),
            Invocation {
                locate: Locate::Module(DEFAULT_MODULE.to_owned()),
                command: Command::Summary { all: false },
            }
        );
        assert_eq!(command("-all"), Command::Summary { all: true });
        assert_eq!(command("summary -all"), Command::Summary { all: true });
    }

    // Test: Each way to pick a VM.
    // Expected: Short numbers are slot indexes; `pid:` takes decimal or hex;
    // anything else is a VM ID prefix.
    #[test]
    fn vm_selectors() {
        assert_eq!(command("vm 3"), Command::Vm(VmSelector::Index(3)));
        assert_eq!(command("vm pid:0x10"), Command::Vm(VmSelector::Pid(16)));
        assert_eq!(command("vm pid:4242"), Command::Vm(VmSelector::Pid(4242)));
        assert_eq!(
            command("vm 6f1a"),
            Command::Vm(VmSelector::VmId("6f1a".to_owned()))
        );
        assert_eq!(
            command("vm 12345678"),
            Command::Vm(VmSelector::VmId("12345678".to_owned()))
        );
    }

    // Test: Event filters, with global options mixed in.
    // Expected: Every filter and the root address are parsed; addresses are
    // hexadecimal and may contain the debugger's backtick separator.
    #[test]
    fn event_filters_and_locate() {
        assert_eq!(
            parse("events -n 10 -vm 2 -a 7ffa`12340000 -level warn -grep Start").unwrap(),
            Invocation {
                locate: Locate::Address(0x7ffa_1234_0000),
                command: Command::Events(EventFilter {
                    count: 10,
                    slot: Some(2),
                    max_level: LEVEL_WARN,
                    grep: Some("Start".to_owned()),
                }),
            }
        );
        assert_eq!(
            parse("-m myadapter diag").unwrap().locate,
            Locate::Module("myadapter".to_owned())
        );
    }

    // Test: Unknown commands, unknown options, missing values, and extra
    // arguments.
    // Expected: Each is an error that names the problem.
    #[test]
    fn errors() {
        for (args, needle) in [
            ("bogus", "unknown command"),
            ("events -x", "unknown events option"),
            ("events -n", "needs a count"),
            ("vm", "vm needs"),
            ("diag extra", "unexpected argument"),
            ("-a zz", "bad address"),
            ("events -level loud", "bad level"),
        ] {
            let err = parse(args).unwrap_err();
            assert!(err.contains(needle), "{args}: {err}");
        }
    }
}
