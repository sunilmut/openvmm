// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use clap::Arg;
use clap::ArgAction;
use clap::Command;
use clap::CommandFactory;
use futures::executor::block_on;
use test_with_tracing::test;

const CLI_NAME: &str = "vmctl";
const HYPHENATED_CLI: &str = "vm-ctl";
const NESTED_COMPLETION_CMD: &str = "dev complete";
const OUT_OF_RANGE_CURSOR: usize = 99;
const SHORT_WRITE_CHUNK: usize = 3;
const STALLED_WRITE_LIMIT: usize = 17;

const FISH_DECLARATION: &str = "function _vm_ctl_complete";
const FISH_INVOCATION: &str =
    "$tokens[1] dev complete --raw \"$buffer\" --position \"$cursor_pos\" $tokens";
const POWERSHELL_DECLARATION: &str = "-CommandName 'vm-ctl'";
const POWERSHELL_INVOCATION: &str = "$completion_subcommand = \"dev complete\" -Split \" \"";
const POWERSHELL_FILE_PATH: &str = "FilePath               = $commandAst.CommandElements[0].Value";
const POWERSHELL_ARG_LIST: &str = "ArgumentList           = $completion_subcommand + (\"--position\", $cursorPosition, \"--raw\", \"`\"$($commandAst.ToString())`\"\", $commandAst.ToString())";
const ZSH_DECLARATION: &str = "#compdef vm-ctl";
const ZSH_INVOCATION: &str = "\"${toks[1]}\" dev complete \\\n            --position $CURSOR \\\n            --raw \"$LBUFFER$RBUFFER\" \\\n            \"${(z)LBUFFER}\"";

struct Cli;

impl CommandFactory for Cli {
    fn command() -> Command {
        Command::new(CLI_NAME)
            .disable_help_flag(true)
            .arg(
                Arg::new("mode")
                    .long("mode")
                    .short('m')
                    .value_parser(["fast", "safe"]),
            )
            .arg(
                Arg::new("port")
                    .long("port")
                    .value_parser(clap::value_parser!(u16)),
            )
            .arg(
                Arg::new("verbose")
                    .long("verbose")
                    .short('v')
                    .action(ArgAction::SetTrue),
            )
            .subcommand(
                Command::new("disk").subcommand(Command::new("create").arg(Arg::new("image"))),
            )
            .subcommand(
                Command::new("network")
                    .disable_help_flag(true)
                    .disable_help_subcommand(true),
            )
    }

    fn command_for_update() -> Command {
        Self::command()
    }
}

struct Positionals;

impl CommandFactory for Positionals {
    fn command() -> Command {
        Command::new(CLI_NAME)
            .disable_help_flag(true)
            .arg(Arg::new("target").value_parser(["alpha", "alpine", "beta"]))
            .arg(Arg::new("image").value_parser(["disk", "floppy"]))
            .arg(
                Arg::new("verbose")
                    .long("verbose")
                    .action(ArgAction::SetTrue),
            )
            .subcommand(Command::new("create"))
    }

    fn command_for_update() -> Command {
        Self::command()
    }
}

// Construct a shell request without process arguments or env changes.
fn request(tokens: &[&str]) -> Complete {
    Complete {
        raw: None,
        position: None,
        cmd: tokens.iter().map(|token| (*token).to_owned()).collect(),
    }
}

// Run a completion request without a custom value provider.
fn complete<C: CommandFactory>(tokens: &[&str]) -> Vec<String> {
    block_on(request(tokens).generate_completions::<C>(None, ()))
}

fn complete_raw<C: CommandFactory>(tokens: &[&str], raw: &str, position: usize) -> Vec<String> {
    let mut args = request(tokens);
    args.raw = Some(raw.into());
    args.position = Some(position);
    block_on(args.generate_completions::<C>(None, ()))
}

fn emit_stub_string(shell: Shell, binary: &str, subcommand: &str) -> String {
    let mut bytes = Vec::new();
    emit_completion_stub(shell, binary, subcommand, &mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}

// Test: Complete root commands, partial names and flag prefixes.
// Expected: Whole words precede flags, each section is sorted, and only
//       matching words remain.
#[test]
fn root_suggestions_are_sorted_and_prefix_filtered() {
    let expected = [
        "disk",
        "help",
        "network",
        "--mode",
        "--port",
        "--verbose",
        "-m",
        "-v",
    ];
    assert_eq!(complete::<Cli>(&[CLI_NAME, ""]), expected);
    assert_eq!(complete::<Cli>(&[CLI_NAME, "d"]), ["disk"]);
    assert_eq!(complete::<Cli>(&[CLI_NAME, "--v"]), ["--verbose"]);
}

// Test: Complete partial values following either spelling of an option.
// Expected: Only matching values for the option are offered, never unrelated
//       flags or commands.
#[test]
fn option_values_are_completed_before_other_arguments() {
    for flag in ["--mode", "-m"] {
        assert_eq!(complete::<Cli>(&[CLI_NAME, flag, "s"]), ["safe"]);
        assert_eq!(complete::<Cli>(&[CLI_NAME, flag, ""]), ["fast", "safe"]);
    }
}

// Test: Complete with explicitly supplied flags and an already-filled option.
// Expected: Used option spellings are omitted; unset options remain offered.
#[test]
fn supplied_options_are_not_suggested_again() {
    assert_eq!(
        complete::<Cli>(&[CLI_NAME, "--verbose", "--mode", "fast", ""]),
        ["disk", "help", "network", "--port"]
    );
}

// Test: Complete and advance through two positional values beside a command.
// Expected: Partial values stay editable, only the next positional is offered,
//       excluding subcommands and earlier completed values.
#[test]
fn positional_values_advance_without_losing_partial_edits() {
    assert_eq!(
        complete::<Positionals>(&[CLI_NAME, "al"]),
        ["alpha", "alpine"]
    );
    assert_eq!(
        complete::<Positionals>(&[CLI_NAME, "alpha", "f"]),
        ["floppy"]
    );
    assert_eq!(
        complete::<Positionals>(&[CLI_NAME, "alpha", "--"]),
        ["--verbose"]
    );
}

// Test: Use a raw cursor mid-word, at whitespace, or past a nonempty argv.
// Expected: Completion uses text left of the cursor and safely falls back to
//       the last option.
#[test]
fn raw_cursor_and_whitespace_determine_the_active_value() {
    assert_eq!(
        complete_raw::<Cli>(
            &[CLI_NAME, "--mode", "safe"],
            "vmctl --mode safe ignored",
            "vmctl --mode s".len(),
        ),
        ["safe"]
    );
    for (raw, position, tokens) in [
        ("vmctl --mode ", 13, [CLI_NAME, "--mode"]),
        ("vmctl --mode", OUT_OF_RANGE_CURSOR, [CLI_NAME, "--mode"]),
    ] {
        assert_eq!(
            complete_raw::<Cli>(&tokens, raw, position),
            ["fast", "safe"]
        );
    }
    assert!(complete_raw::<Cli>(&[CLI_NAME], CLI_NAME, CLI_NAME.len()).is_empty());
}

// Test: Invoke completion standalone or as a cargo-style subcommand.
// Expected: Only an actually matching parent executable is removed.
#[test]
fn parent_command_stripping_preserves_the_actual_tool_arguments() {
    for tokens in [
        vec!["cargo", CLI_NAME, "--mode", "s"],
        vec![CLI_NAME, "--mode", "s"],
    ] {
        assert_eq!(
            block_on(request(&tokens).generate_completions::<Cli>(Some("cargo"), ())),
            ["safe"]
        );
    }
}

struct ImageCompleter;

impl CustomCompleterFactory for ImageCompleter {
    type CustomCompleter = Self;

    async fn build(&self, ctx: &RootCtx<'_>) -> Self {
        assert_eq!(ctx.command.get_name(), CLI_NAME);
        assert_eq!((ctx.prev_arg, ctx.to_complete), ("create", "u"));
        let (_, disk) = ctx.matches.subcommand().unwrap();
        let (_, create) = disk.subcommand().unwrap();
        assert_eq!(create.get_one::<String>("image").unwrap(), "u");
        Self
    }
}

impl CustomCompleter for ImageCompleter {
    async fn complete(&self, _: &RootCtx<'_>, path: &[&str], arg: &str) -> Vec<String> {
        assert_eq!(path, [CLI_NAME, "disk", "create"]);
        assert_eq!(arg, "image");
        vec!["ubuntu".into(), "debian".into(), "utility".into()]
    }
}

// Test: Complete a dynamic image name inside two nested subcommands.
// Expected: The provider receives root matches and full path; results are
//       filtered and sorted.
#[test]
fn nested_custom_completion_receives_the_full_public_context() {
    assert_eq!(
        block_on(
            request(&[CLI_NAME, "disk", "create", "u"])
                .generate_completions::<Cli>(None, ImageCompleter)
        ),
        ["ubuntu", "utility"]
    );
    assert_eq!(complete::<Cli>(&[CLI_NAME, "disk", "--h"]), ["--help"]);
    assert!(complete::<Cli>(&[CLI_NAME, "network", "--h"]).is_empty());
}

struct PortCompleter;

impl CustomCompleterFactory for PortCompleter {
    type CustomCompleter = Self;

    async fn build(&self, ctx: &RootCtx<'_>) -> Self {
        assert_eq!(ctx.matches.get_one::<String>("port").unwrap(), "6bad");
        assert!(
            ctx.command
                .clone()
                .try_get_matches_from([CLI_NAME, "--port", "6bad"])
                .is_err()
        );
        Self
    }
}

impl CustomCompleter for PortCompleter {
    async fn complete(&self, _: &RootCtx<'_>, path: &[&str], arg: &str) -> Vec<String> {
        assert_eq!(path, [CLI_NAME]);
        assert_eq!(arg, "port");
        vec!["6bad-port".into(), "67".into()]
    }
}

// Test: Complete an unfinished value that the numeric parser would reject.
// Expected: Raw input reaches the provider without loosening the original
//       command's parser, and only its matching candidate is returned.
#[test]
fn typed_value_parsers_are_loosened_for_custom_completion() {
    assert_eq!(
        block_on(
            request(&[CLI_NAME, "--port", "6bad"]).generate_completions::<Cli>(None, PortCompleter)
        ),
        ["6bad-port"]
    );
}

// Test: Parse the public completion request with one or both raw cursor args.
// Expected: Raw text and position require each other; trailing hyphenated argv
//       remains intact.
#[test]
fn completion_request_parser_requires_paired_cursor_arguments() {
    assert!(Complete::try_parse_from(["complete", "--raw", CLI_NAME]).is_err());
    assert!(Complete::try_parse_from(["complete", "--position", "0"]).is_err());
    let args = Complete::try_parse_from([
        "complete",
        "--raw",
        "vmctl --mode s",
        "--position",
        "14",
        "--",
        CLI_NAME,
        "--mode",
        "s",
    ])
    .unwrap();
    assert_eq!(args.raw.as_deref(), Some("vmctl --mode s"));
    assert_eq!(args.position, Some(14));
    assert_eq!(args.cmd, [CLI_NAME, "--mode", "s"]);
}

// Test: Generate each shell adapter for a hyphenated binary and nested command.
// Expected: All placeholders are replaced, and each adapter invokes the nested
//       command while forwarding the shell's raw line, cursor, and tokens.
#[test]
fn shell_adapters_substitute_binary_and_nested_subcommand() {
    for (shell, declaration, invocation) in [
        (Shell::Fish, FISH_DECLARATION, FISH_INVOCATION),
        (
            Shell::Powershell,
            POWERSHELL_DECLARATION,
            POWERSHELL_INVOCATION,
        ),
        (Shell::Zsh, ZSH_DECLARATION, ZSH_INVOCATION),
    ] {
        let script = emit_stub_string(shell, HYPHENATED_CLI, NESTED_COMPLETION_CMD);
        assert!(script.contains(declaration));
        assert!(script.contains(invocation));
        if script.contains("Register-ArgumentCompleter") {
            assert!(script.contains(POWERSHELL_FILE_PATH));
            assert!(script.contains(POWERSHELL_ARG_LIST));
        }
        assert!(!script.contains("__COMMAND_NAME"));
        assert!(!script.contains("__COMPLETION_SUBCOMMAND__"));
    }
}

struct ClosedWriter;

impl std::io::Write for ClosedWriter {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "adapter sink closed",
        ))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Test: Emit a completion adapter to a writer whose pipe has closed.
// Expected: The original typed I/O error is returned, not reported as success.
#[test]
fn adapter_write_errors_are_propagated() {
    let error =
        emit_completion_stub(Shell::Fish, CLI_NAME, "complete", &mut ClosedWriter).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(error.to_string(), "adapter sink closed");
}

struct PartialWriter {
    bytes: Vec<u8>,
    remaining: usize,
}

impl std::io::Write for PartialWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let count = bytes.len().min(SHORT_WRITE_CHUNK).min(self.remaining);
        self.bytes.extend_from_slice(&bytes[..count]);
        self.remaining -= count;
        Ok(count)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Test: Emit an adapter through short writes and a sink that stops midway.
// Expected: Short writes preserve the full output; a stalled sink returns
//       WriteZero after writing only its accepted prefix.
#[test]
fn adapter_short_writes_preserve_output_and_report_stalled_sinks() {
    for shell in [Shell::Fish, Shell::Powershell, Shell::Zsh] {
        let expected = emit_stub_string(shell.clone(), HYPHENATED_CLI, NESTED_COMPLETION_CMD);
        let mut writer = PartialWriter {
            bytes: Vec::new(),
            remaining: usize::MAX,
        };
        emit_completion_stub(
            shell.clone(),
            HYPHENATED_CLI,
            NESTED_COMPLETION_CMD,
            &mut writer,
        )
        .unwrap();
        assert_eq!(writer.bytes, expected.as_bytes());

        let mut stalled = PartialWriter {
            bytes: Vec::new(),
            remaining: STALLED_WRITE_LIMIT,
        };
        let error =
            emit_completion_stub(shell, HYPHENATED_CLI, NESTED_COMPLETION_CMD, &mut stalled)
                .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WriteZero);
        assert_eq!(stalled.bytes, expected.as_bytes()[..STALLED_WRITE_LIMIT]);
    }
}

// IGNORED: The raw cursor is passed directly to str::split_at without checking
//       a UTF-8 byte boundary, so this valid shell character offset panics.
//
// Test: Complete a raw cursor given as a character offset in multibyte text.
// Expected: An invalid byte boundary does not panic.
#[test]
#[ignore = "product bug: raw cursor inside UTF-8 text panics in split_at"]
fn multibyte_raw_cursor_does_not_panic() {
    assert!(complete_raw::<Cli>(&[CLI_NAME, "\u{e9}"], "vmctl \u{e9}", 7).is_empty());
}

// IGNORED: The out-of-range fallback unwraps cmd.last() on an empty argv.
//
// Test: Supply a raw cursor past the line when no tokenized argv is given.
// Expected: Empty argv fallback does not panic and offers root candidates.
#[test]
#[ignore = "product bug: out-of-range cursor unwraps an empty argv"]
fn out_of_range_raw_cursor_with_empty_argv_does_not_panic() {
    assert_eq!(
        complete_raw::<Cli>(&[], CLI_NAME, OUT_OF_RANGE_CURSOR),
        complete::<Cli>(&[CLI_NAME, ""])
    );
}

// IGNORED: The help-flag transformation visits subcommands but not the root,
//       so its built-in help argument is absent from completion suggestions.
//
// Test: Ask for the built-in help flag of an otherwise empty root command.
// Expected: The root command offers its help option like nested subcommands.
#[test]
#[ignore = "product bug: root built-in help is not included in completion suggestions"]
fn root_builtin_help_remains_completable() {
    struct DefaultHelp;

    impl CommandFactory for DefaultHelp {
        fn command() -> Command {
            Command::new(CLI_NAME)
        }

        fn command_for_update() -> Command {
            Self::command()
        }
    }

    assert_eq!(complete::<DefaultHelp>(&[CLI_NAME, "--h"]), ["--help"]);
}

// IGNORED: An empty previous token matches an option's missing short spelling,
//       causing an empty request to complete port values instead of root items.
//
// Test: Complete with empty tokenized argv or an empty raw command line.
// Expected: Both forms offer the same root candidates as an empty word.
#[test]
#[ignore = "product bug: empty previous token matches a missing flag spelling"]
fn empty_requests_offer_root_candidates() {
    let expected = complete::<Cli>(&[CLI_NAME, ""]);
    assert_eq!(complete::<Cli>(&[]), expected);
    assert_eq!(complete_raw::<Cli>(&[CLI_NAME], "", 0), expected);
}

// IGNORED: The shell's empty final token is recorded as a filled positional,
//       skipping the next positional and offering subcommands instead.
//
// Test: Complete an empty second positional after selecting the first value.
// Expected: Only the second positional's values and available flags appear.
#[test]
#[ignore = "product bug: empty final token suppresses the next positional's candidates"]
fn empty_next_positional_offers_its_values() {
    assert_eq!(
        complete::<Positionals>(&[CLI_NAME, "alpha", ""]),
        ["disk", "floppy", "--verbose"]
    );
}

struct MixedModeCompleter;

impl CustomCompleterFactory for MixedModeCompleter {
    type CustomCompleter = Self;

    async fn build(&self, ctx: &RootCtx<'_>) -> Self {
        assert_eq!(ctx.prev_arg, "--mode");
        Self
    }
}

impl CustomCompleter for MixedModeCompleter {
    async fn complete(&self, _: &RootCtx<'_>, path: &[&str], arg: &str) -> Vec<String> {
        assert_eq!(path, [CLI_NAME]);
        assert_eq!(arg, "mode");
        vec![
            "r\u{e9}sum\u{e9}".into(),
            "resume".into(),
            "r\u{e9}sidence".into(),
            "r\u{e9}sum\u{e9} with spaces 'quoted'\\path:$value".into(),
        ]
    }
}

// Test: Merge static/dynamic mode choices and complete inside a multibyte word.
// Expected: Empty prefix keeps both sources in order; a valid UTF-8 byte cursor
//       uses only the left prefix and preserves full Unicode candidates,
//       including whitespace and metacharacters without engine-side escaping.
#[test]
fn mixed_value_sources_preserve_unicode_prefixes_at_valid_byte_cursors() {
    assert_eq!(
        block_on(
            request(&[CLI_NAME, "--mode", ""])
                .generate_completions::<Cli>(None, MixedModeCompleter)
        ),
        [
            "fast",
            "resume",
            "r\u{e9}sidence",
            "r\u{e9}sum\u{e9}",
            "r\u{e9}sum\u{e9} with spaces 'quoted'\\path:$value",
            "safe",
        ]
    );
    let mut args = request(&[CLI_NAME, "--mode", "r\u{e9}mainder", "ignored"]);
    args.raw = Some("vmctl --mode r\u{e9}mainder ignored".into());
    args.position = Some("vmctl --mode r\u{e9}".len());
    assert_eq!(
        block_on(args.generate_completions::<Cli>(None, MixedModeCompleter)),
        [
            "r\u{e9}sidence",
            "r\u{e9}sum\u{e9}",
            "r\u{e9}sum\u{e9} with spaces 'quoted'\\path:$value",
        ]
    );
}
