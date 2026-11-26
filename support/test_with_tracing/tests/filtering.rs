// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Public tracing initialization tested with process-isolated log settings.

use std::process::Command;
use test_with_tracing::test;

const CHILD_ENV: &str = "OPENVMM_TRACE_FILTER_CHILD";
const RUST_LOG_ENV: &str = "RUST_LOG";
const CONCURRENT_INIT_THREADS: usize = 8;
const ANSI_ESCAPE: char = '\u{1b}';
const PROBE_TEST_NAME: &str = "filtering_and_repeated_initialization";

const MARKERS: [&str; 6] = [
    "other debug marker",
    "other trace marker",
    "permitted debug marker",
    "permitted trace marker",
    "silenced error marker",
    "other info marker",
];

const FILTER_CASES: [(Option<&str>, [bool; 6]); 3] = [
    (None, [true, false, true, false, true, true]),
    (
        Some("warn,permitted=debug,silenced=off"),
        [false, false, true, false, false, false],
    ),
    (Some("trace"), [true, true, true, true, true, true]),
];

fn emit_probe_events() {
    std::thread::scope(|scope| {
        for _ in 0..CONCURRENT_INIT_THREADS {
            scope.spawn(test_with_tracing::init);
        }
    });
    tracing::debug!(target: "other", "other debug marker");
    tracing::trace!(target: "other", "other trace marker");
    tracing::debug!(target: "permitted", "permitted debug marker");
    tracing::trace!(target: "permitted", "permitted trace marker");
    tracing::error!(target: "silenced", "silenced error marker");
    tracing::info!(target: "other", "other info marker");
}

fn run_isolated_probe(test_name: &str, filter: Option<&str>) -> String {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", test_name, "--nocapture"]);
    command.env(CHILD_ENV, "1");
    match filter {
        Some(filter) => command.env(RUST_LOG_ENV, filter),
        None => command.env_remove(RUST_LOG_ENV),
    };
    let output = command.output().unwrap();
    assert!(output.status.success(), "{filter:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

// Test: Initialize repeatedly and concurrently with default, target-specific,
//       and trace-level environment filters in isolated test processes.
// Expected: Levels and emitted output honor the selected filter without ANSI
//       escapes or duplicate-subscriber failures.
#[test]
fn filtering_and_repeated_initialization() {
    if std::env::var_os(CHILD_ENV).is_some() {
        emit_probe_events();
        return;
    }

    for (filter, expected) in FILTER_CASES {
        let stdout = run_isolated_probe(PROBE_TEST_NAME, filter);
        for (marker, enabled) in MARKERS.into_iter().zip(expected) {
            assert_eq!(stdout.contains(marker), enabled, "{filter:?}: {stdout}");
        }
        assert!(!stdout.contains(ANSI_ESCAPE), "{stdout:?}");
    }
}
