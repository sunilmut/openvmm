// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for Underhill confidentiality environment policy resolution.

use std::ffi::OsStr;
use std::process::Command;
use std::string::String;

#[derive(Debug, PartialEq, Eq)]
struct Policy {
    confidential: bool,
    debug: bool,
    filtering: bool,
}

fn eval_policy(values: [Option<&OsStr>; 4]) -> Policy {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "tests::policy_fixture",
            "--ignored",
            "--nocapture",
        ])
        .env("CONFIDENTIALITY_FIXTURE", "1");
    for (name, value) in [
        "OPENHCL_CONFIDENTIAL",
        "UNDERHILL_CONFIDENTIAL",
        "OPENHCL_CONFIDENTIAL_DEBUG",
        "UNDERHILL_CONFIDENTIAL_DEBUG",
    ]
    .into_iter()
    .zip(values)
    {
        match value {
            Some(value) => {
                command.env(name, value);
            }
            None => {
                command.env_remove(name);
            }
        }
    }
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let line = stdout
        .lines()
        .find_map(|line| line.strip_prefix("policy:"))
        .unwrap_or_else(|| panic!("missing policy line: {stdout}"));
    let mut parts = line.split(',');
    let confidential = parts.next().unwrap().parse().unwrap();
    let debug = parts.next().unwrap().parse().unwrap();
    let filtering = parts.next().unwrap().parse().unwrap();
    assert_eq!(parts.next(), None);
    Policy {
        confidential,
        debug,
        filtering,
    }
}

fn flag(enabled: bool) -> Option<&'static OsStr> {
    enabled.then_some(OsStr::new("1"))
}

// Test: Resolve confidentiality and debug policy for current and legacy flags.
// Expected: Either confidential flag enables restrictions; either debug flag
//       explicitly disables them, without coupling the two independent inputs.
#[test]
fn current_and_legacy_flags_preserve_diagnostic_restriction_policy() {
    for confidential in [false, true] {
        for debug in [false, true] {
            for legacy_cvm in [false, true] {
                for legacy_debug in [false, true] {
                    let values = [
                        flag(confidential),
                        flag(legacy_cvm),
                        flag(debug),
                        flag(legacy_debug),
                    ];
                    let expected_cvm = confidential || legacy_cvm;
                    let expected_debug = debug || legacy_debug;
                    assert_eq!(
                        eval_policy(values),
                        Policy {
                            confidential: expected_cvm,
                            debug: expected_debug,
                            filtering: expected_cvm && !expected_debug,
                        }
                    );
                }
            }
        }
    }
}

// Test: Supply explicitly disabled and empty flags alongside enabled aliases.
// Expected: Disabled values neither enable restrictions/debugging themselves
//       nor mask an independently enabled alias.
#[test]
fn empty_and_zero_flags_do_not_mask_enabled_aliases() {
    let on = Some(OsStr::new("1"));
    for raw in ["", "0"] {
        let off = Some(OsStr::new(raw));
        let cases = [
            ([off, off, off, off], false, false),
            ([off, on, off, off], true, false),
            ([on, off, off, off], true, false),
            ([on, off, off, on], true, true),
            ([off, on, on, off], true, true),
        ];
        for (values, confidential, debug) in cases {
            assert_eq!(
                eval_policy(values),
                Policy {
                    confidential,
                    debug,
                    filtering: confidential && !debug,
                }
            );
        }
    }
}

// Test: Evaluate the public policy with process-isolated environment inputs.
// Expected: The diagnostic restriction decision is emitted without mutation
//       of shared environment variables or private OnceLock state.
// IGNORED: Parent tests invoke this fixture in isolated child processes.
//       Its ignored status is host-fixture control, not a product failure.
#[test]
#[ignore = "subprocess fixture invoked by parent tests"]
fn policy_fixture() {
    assert_eq!(std::env::var("CONFIDENTIALITY_FIXTURE").unwrap(), "1");
    std::println!(
        "policy:{},{},{}",
        crate::is_confidential_vm(),
        crate::confidential_debug_enabled(),
        crate::confidential_filtering_enabled(),
    );
}
