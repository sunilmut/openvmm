// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

/// Initializes compiler flags for building a minimal kernel using the
/// `minimal_rt` crate.
///
/// Only does anything if the `MINIMAL_RT_BUILD` environment variable is set.
///
/// Also, sets the `minimal_rt` `cfg` so that code can detect that it should
/// build for running as a minimal kernel.
pub fn init() -> bool {
    println!("cargo:rustc-check-cfg=cfg(minimal_rt)");

    // If the user sets this environment variable, build the binary for use as a
    // boot loader. Otherwise, just build a stub binary for unit tests, clippy,
    // rust-analyzer, etc.
    //
    // We don't use a feature for this because because this would break
    // `--all-features`. We don't use a profile or something for this because
    // cargo doesn't want us to know about custom profiles. There's no other
    // mechanism I know of to communicate this information through cargo.
    println!("cargo:rerun-if-env-changed=MINIMAL_RT_BUILD");
    if matches!(
        std::env::var("MINIMAL_RT_BUILD").as_deref().ok(),
        None | Some("")
    ) {
        return false;
    }

    let triple = std::env::var("TARGET").unwrap();
    let unsupported = |supported_triple| {
        panic!(
            "build is only supported with the {} target, not {}, clear MINIMAL_RT_BUILD",
            supported_triple, triple
        );
    };
    // xtask-fmt allow-target-arch sys-crate
    match std::env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "x86_64" => {
            // This is the supported triple for x86-64 because, compared to a
            // linux target, it disables the red zone (needed to prevent
            // interrupts from overwriting the stack) and it disables use of SSE
            // by default (needed to avoid accidentally using SSE intrinstics in
            // various places).
            //
            // No special linker flags are needed.
            if triple != "x86_64-unknown-none" {
                unsupported("x86_64-unknown-none");
            }
        }
        "aarch64" => {
            match triple.as_str() {
                "aarch64-minimal_rt-none" => {
                    // This is a custom target, defined via
                    // aarch64-minimal_rt-none.json. So, it requires
                    // RUSTC_BOOTSTRAP=1 or an unstable toolchain in order to
                    // use `-Zbuild-std`.
                    //
                    // It is aarch64-unknown-none with support for static PIE
                    // binaries, which we need to support loading the image
                    // anywhere in PA space.
                }
                "aarch64-unknown-linux-musl" => {
                    // This target works (it supports static PIE binaries) and
                    // does not require an unstable toolchain, but it is
                    // difficult to build from non-Linux host environments.
                    //
                    // This does require some tweaks to the linker flags.
                    //
                    // Don't include the _start entry point.
                    println!("cargo:rustc-link-arg=-nostartfiles");
                    // Make the executable relocatable.
                    println!("cargo:rustc-link-arg=-static-pie");
                }
                _ => {
                    unsupported("aarch64-unknown-linux-musl");
                }
            }
        }
        arch => panic!("unsupported arch {arch}"),
    }

    println!("cargo:rustc-cfg=minimal_rt");
    true
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::process::Output;
    use test_with_tracing::test;

    const MINIMAL_RT_BUILD_ENV: &str = "MINIMAL_RT_BUILD";
    const TARGET_ENV: &str = "TARGET";
    const FIXTURE_TEST_NAME: &str = "tests::build_script_fixture";
    const BUILD_ENABLED_PREFIX: &str = "build-enabled=";
    const CHECK_CFG_DIRECTIVE: &str = "cargo:rustc-check-cfg=cfg(minimal_rt)";
    const RERUN_ENV_DIRECTIVE: &str = "cargo:rerun-if-env-changed=MINIMAL_RT_BUILD";
    const ENABLE_CFG_DIRECTIVE: &str = "cargo:rustc-cfg=minimal_rt";
    const BASE_DIRECTIVES: &[&str] = &[CHECK_CFG_DIRECTIVE, RERUN_ENV_DIRECTIVE];
    const MUSL_LINKER_DIRECTIVES: &[&str] = &[
        "cargo:rustc-link-arg=-nostartfiles",
        "cargo:rustc-link-arg=-static-pie",
    ];

    fn run_build(build: Option<&str>, arch: Option<&str>, target: Option<&str>) -> Output {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", FIXTURE_TEST_NAME, "--ignored", "--nocapture"]);
        for (key, value) in [
            (MINIMAL_RT_BUILD_ENV, build),
            // xtask-fmt allow-target-arch sys-crate
            ("CARGO_CFG_TARGET_ARCH", arch),
            (TARGET_ENV, target),
        ] {
            command.env_remove(key);
            if let Some(value) = value {
                command.env(key, value);
            }
        }
        let source_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let cwd = std::env::current_dir().unwrap();
        assert!(source_root.is_absolute());
        assert!(
            cwd.starts_with(source_root),
            "child cwd outside source worktree: {cwd:?}"
        );
        command.current_dir(cwd);
        command.output().unwrap()
    }

    fn directives(output: &Output) -> Vec<String> {
        String::from_utf8(output.stdout.clone())
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("cargo:"))
            .map(str::to_owned)
            .collect()
    }

    // Test: Invoke the real build initializer in an isolated child environment.
    // Expected: Returned build mode and Cargo directives reach the parent;
    //           ignored so normal runs do not execute this fixture directly.
    #[test]
    #[ignore = "subprocess fixture for build environment tests, not a product regression"]
    fn build_script_fixture() {
        println!("{BUILD_ENABLED_PREFIX}{}", super::init());
    }

    // Test: Leave MINIMAL_RT_BUILD unset or empty without Cargo target vars.
    // Expected: Init stays in stub mode and emits only check-cfg and rerun
    //           directives without reading absent target variables.
    #[test]
    fn absent_or_empty_switch_is_a_stub_build() {
        for build in [None, Some("")] {
            let output = run_build(build, None, None);
            assert!(output.status.success(), "{output:?}");
            assert_eq!(directives(&output), BASE_DIRECTIVES);
            let stdout = std::str::from_utf8(&output.stdout).unwrap();
            assert!(stdout.contains(&format!("{BUILD_ENABLED_PREFIX}false")));
        }
    }

    // Test: Enable each supported arch/target triple in child processes.
    // Expected: Only aarch64 musl emits static-PIE/nostartfiles flags; every
    //           supported target enables minimal_rt even with switch "0".
    #[test]
    fn supported_targets_emit_only_their_required_linker_flags() {
        for (arch, target, extra_flags) in [
            ("x86_64", "x86_64-unknown-none", &[][..]),
            ("aarch64", "aarch64-minimal_rt-none", &[][..]),
            (
                "aarch64",
                "aarch64-unknown-linux-musl",
                MUSL_LINKER_DIRECTIVES,
            ),
        ] {
            let output = run_build(Some("0"), Some(arch), Some(target));
            assert!(output.status.success(), "{output:?}");
            let mut expected = BASE_DIRECTIVES.to_vec();
            expected.extend_from_slice(extra_flags);
            expected.push(ENABLE_CFG_DIRECTIVE);
            assert_eq!(directives(&output), expected);
            let stdout = std::str::from_utf8(&output.stdout).unwrap();
            assert!(stdout.contains(&format!("{BUILD_ENABLED_PREFIX}true")));
        }
    }

    // Test: Request unsupported architectures and incompatible target triples.
    // Expected: Init fails with actionable diagnostics and emits only base
    //           directives without enabling minimal_rt or linker flags.
    #[test]
    fn unsupported_targets_fail_without_enabling_minimal_rt() {
        for (arch, target, diagnostic) in [
            ("x86_64", "x86_64-unknown-linux-musl", "x86_64-unknown-none"),
            (
                "aarch64",
                "aarch64-unknown-none",
                "aarch64-unknown-linux-musl",
            ),
            (
                "riscv64",
                "riscv64gc-unknown-none-elf",
                "unsupported arch riscv64",
            ),
        ] {
            let output = run_build(Some("yes"), Some(arch), Some(target));
            assert!(!output.status.success());
            let stderr = std::str::from_utf8(&output.stderr).unwrap();
            assert!(stderr.contains(diagnostic));
            assert_eq!(directives(&output), BASE_DIRECTIVES);
        }
    }
}
