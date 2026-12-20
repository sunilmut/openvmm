// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::process::Command;
use std::process::Output;
use test_with_tracing::test;

const CHILD_ENV: &str = "OPENVMM_BUILD_ARCH_TEST_CHILD";
const GUEST_TARGET_ENV: &str = "OPENVMM_GUEST_TARGET";
// xtask-fmt allow-target-arch oneoff-guest-arch-impl
const HOST_ARCH_ENV: &str = "CARGO_CFG_TARGET_ARCH";
const RERUN_DIRECTIVE: &str = "cargo:rerun-if-env-changed=OPENVMM_GUEST_TARGET";
const NATIVE_CFG_DIRECTIVE: &str = "cargo:rustc-cfg=guest_is_native";
const CHECK_GUEST_ARCH_DIRECTIVE: &str =
    "cargo:rustc-check-cfg=cfg(guest_arch, values(\"x86_64\",\"aarch64\"))";
const CHECK_NATIVE_DIRECTIVE: &str = "cargo:rustc-check-cfg=cfg(guest_is_native)";

fn run_build_script(test_name: &str, host: &str, guest: Option<&str>) -> Output {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD_ENV, "1")
        .env(HOST_ARCH_ENV, host)
        .env_remove(GUEST_TARGET_ENV);
    if let Some(guest) = guest {
        command.env(GUEST_TARGET_ENV, guest);
    }
    command.output().unwrap()
}

fn cargo_directives(output: &Output) -> Vec<String> {
    String::from_utf8(output.stdout.clone())
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("cargo:"))
        .map(str::to_owned)
        .collect()
}

fn expected_valid_directives(expected_guest: &str, native: bool) -> Vec<String> {
    let mut expected = vec![
        RERUN_DIRECTIVE.to_owned(),
        format!("cargo:rustc-cfg=guest_arch=\"{expected_guest}\""),
    ];
    if native {
        expected.push(NATIVE_CFG_DIRECTIVE.to_owned());
    }
    expected.extend([
        CHECK_GUEST_ARCH_DIRECTIVE.to_owned(),
        CHECK_NATIVE_DIRECTIVE.to_owned(),
    ]);
    expected
}

// Test: Run the public emitter for native, matching, and cross-guest builds.
// Expected: Exact Cargo directives select the guest independently of the host,
//           emit guest_is_native only when matched, and advertise check-cfg.
#[test]
fn emit_guest_arch_native_and_cross_guest_directives() {
    // Run the emitter in a child so shared env vars are never mutated.
    if std::env::var_os(CHILD_ENV).is_some() {
        crate::emit_guest_arch();
        return;
    }
    let test_name = "tests::emit_guest_arch_native_and_cross_guest_directives";
    for (host, guest, expected_guest, native) in [
        ("x86_64", None, "x86_64", true),
        ("aarch64", None, "aarch64", true),
        ("x86_64", Some("x86_64"), "x86_64", true),
        ("aarch64", Some("aarch64"), "aarch64", true),
        ("x86_64", Some("aarch64"), "aarch64", false),
        ("aarch64", Some("x86_64"), "x86_64", false),
    ] {
        let output = run_build_script(test_name, host, guest);
        assert!(
            output.status.success(),
            "host={host}, guest={guest:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            cargo_directives(&output),
            expected_valid_directives(expected_guest, native),
            "host={host}, guest={guest:?}"
        );
    }
}

// Test: Run the public emitter with unsupported host or guest architectures.
// Expected: The build script fails with the offending target name and emits
//           only the rerun-if-env-changed directive before panicking.
#[test]
fn emit_guest_arch_rejects_unsupported_targets() {
    if std::env::var_os(CHILD_ENV).is_some() {
        crate::emit_guest_arch();
        return;
    }
    let test_name = "tests::emit_guest_arch_rejects_unsupported_targets";
    for (host, guest, expected_error) in [
        ("x86_64", Some("riscv64"), "unknown guest arch 'riscv64'"),
        ("aarch64", Some(""), "unknown guest arch ''"),
        ("riscv64", None, "unknown guest arch 'riscv64'"),
    ] {
        let output = run_build_script(test_name, host, guest);
        assert!(!output.status.success(), "host={host}, guest={guest:?}");
        let stderr = String::from_utf8(output.stderr.clone()).unwrap();
        assert!(stderr.contains(expected_error), "{stderr}");
        assert_eq!(
            cargo_directives(&output),
            [RERUN_DIRECTIVE],
            "host={host}, guest={guest:?}"
        );
    }
}

// Test: Parse noncanonical architecture names from build-script env values.
// Expected: Aliases, case changes, whitespace, and target triples are rejected
//           without normalization, retaining the exact invalid value.
#[test]
fn guest_arch_parser_rejects_noncanonical_spellings() {
    for (input, expected_error) in [
        ("X86_64", "unknown guest arch 'X86_64'"),
        ("AARCH64", "unknown guest arch 'AARCH64'"),
        (" x86_64", "unknown guest arch ' x86_64'"),
        ("x86_64 ", "unknown guest arch 'x86_64 '"),
        ("aarch64\n", "unknown guest arch 'aarch64\n'"),
        (
            "x86_64-unknown-linux-gnu",
            "unknown guest arch 'x86_64-unknown-linux-gnu'",
        ),
        ("arm64", "unknown guest arch 'arm64'"),
        ("", "unknown guest arch ''"),
    ] {
        assert_eq!(
            input.parse::<crate::GuestArch>().err().as_deref(),
            Some(expected_error),
            "input={input:?}"
        );
    }
}
