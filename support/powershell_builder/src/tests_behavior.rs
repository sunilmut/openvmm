// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::Array;
use super::HashTable;
use super::PowerShellBuilder;
use super::RawVal;
use super::Script;
use super::Value;
use super::Variable;
use std::ffi::OsStr;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;
use test_with_tracing::test;

const PS_INVOCATION_PREFIX: [&str; 3] = ["-NoProfile", "-NonInteractive", "-Command"];
const SAMPLE_GUID_STR: &str = "01234567-89ab-cdef-0123-456789abcdef";
const SAMPLE_TIMESTAMP_STR: &str = "2026-01-02T03:04:05Z";
const SAMPLE_WINDOWS_PATH: &str = r"C:\some dir\$name's.txt";
const QUOTED_WINDOWS_PATH: &str = r"'C:\some dir\$name''s.txt'";
const TYPOGRAPHIC_RIGHT_APOSTROPHE: &str = "\u{2019}";

fn assert_ps_args(command: &Command, expected: &[&str]) {
    assert!(matches!(
        command.get_program().to_str(),
        Some("pwsh.exe" | "powershell.exe")
    ));
    let actual: Vec<OsString> = command.get_args().map(OsStr::to_owned).collect();
    let expected_all: Vec<OsString> = PS_INVOCATION_PREFIX
        .into_iter()
        .chain(expected.iter().copied())
        .map(OsString::from)
        .collect();
    assert_eq!(actual, expected_all);
}

// Test: Assign a cmdlet result with required and optional flags, named
// arguments, and positional values.
// Expected: Present arguments retain order, absent optional arguments are
// omitted, and literal paths escape ASCII apostrophes.
#[test]
fn assignment_and_optional_arguments_preserve_order() {
    let variable = Variable::new("items");
    let command = PowerShellBuilder::new()
        .cmdlet_to_var("Get-Item", &variable)
        .flag("Literal")
        .flag_opt(Some("Force"))
        .flag_opt(None::<&str>)
        .arg("Path", SAMPLE_WINDOWS_PATH)
        .arg_opt("Depth", Some(3u32))
        .arg_opt("Unused", None::<u32>)
        .positional_opt(Some("tail"))
        .positional_opt(None::<&str>)
        .finish()
        .build();
    assert_ps_args(
        &command,
        &[
            "$items",
            "=",
            "Get-Item",
            "-Literal",
            "-Force",
            "-Path",
            QUOTED_WINDOWS_PATH,
            "-Depth",
            "3",
            "'tail'",
        ],
    );
}

// Test: Chain a cmdlet assignment through a pipeline with a script block and
// start a second statement referencing the variable.
// Expected: Pipeline separators, raw script blocks, statement terminators,
// and variable references emit without extra quoting.
#[test]
fn pipelines_and_statements_compose_without_extra_quoting() {
    let variable = Variable::new("items");
    let command = PowerShellBuilder::new()
        .cmdlet_to_var("Get-Item", &variable)
        .pipeline()
        .cmdlet("Where-Object")
        .positional(Script::new("$_.Enabled"))
        .next()
        .cmdlet("Write-Output")
        .positional(&variable)
        .finish()
        .build();
    assert_ps_args(
        &command,
        &[
            "$items",
            "=",
            "Get-Item",
            "|",
            "Where-Object",
            "{ $_.Enabled }",
            ";",
            "Write-Output",
            "$items",
        ],
    );
}

// Test: Nest arrays, dictionaries, booleans, and trusted expressions in a
// single command argument.
// Expected: Nesting preserves PowerShell types, empty collections, and
// dictionary entry order.
#[test]
fn nested_collections_and_owned_values_preserve_expression_boundaries() {
    let entries = HashTable::new([
        ("labels", Value::new(Array::new(["a'b", "second"]))),
        ("enabled", Value::new(true)),
        ("disabled", Value::new(false)),
        ("empty", Value::new(Array::new(Vec::<u32>::new()))),
        ("expression", Value::new(RawVal::new("$env:TEMP"))),
    ]);
    let command = PowerShellBuilder::new()
        .cmdlet("Write-Output")
        .positional(Array::new([
            Value::new(entries),
            Value::new(HashTable::<String, String>::new([])),
        ]))
        .finish()
        .build();
    assert_ps_args(
        &command,
        &[
            "Write-Output",
            "@(@{'labels'=@('a''b'; 'second'); 'enabled'=$true; 'disabled'=$false; 'empty'=@(); 'expression'=$env:TEMP}; @{})",
        ],
    );
}

// Test: Pass numeric boundary values and fractional values in one array.
// Expected: Numeric values stay unquoted and retain their sign, precision,
// and integer width.
#[test]
fn numeric_arrays_keep_values_as_powershell_numbers() {
    let values = [
        Value::new(u8::MAX),
        Value::new(u16::MAX),
        Value::new(u32::MAX),
        Value::new(u64::MAX),
        Value::new(i8::MIN),
        Value::new(i16::MIN),
        Value::new(i32::MIN),
        Value::new(i64::MIN),
        Value::new(-1.25f32),
        Value::new(0.125f64),
    ];
    let command = PowerShellBuilder::new()
        .cmdlet("Measure-Object")
        .arg("InputObject", Array::new(values))
        .finish()
        .build();
    assert_ps_args(
        &command,
        &[
            "Measure-Object",
            "-InputObject",
            "@(255; 65535; 4294967295; 18446744073709551615; -128; -32768; -2147483648; -9223372036854775808; -1.25; 0.125)",
        ],
    );
}

// Test: Build a command from borrowed/owned paths, a GUID, a timestamp, and
// an owned string value.
// Expected: Display values and path arguments are literal strings and never
// become script syntax.
#[test]
fn paths_display_types_and_owned_strings_remain_literal_arguments() {
    let path = PathBuf::from(SAMPLE_WINDOWS_PATH);
    let guid: guid::Guid = SAMPLE_GUID_STR.parse().unwrap();
    let timestamp: jiff::Timestamp = SAMPLE_TIMESTAMP_STR.parse().unwrap();
    let label = Value::new(String::from("a'$(value)"));
    let command = PowerShellBuilder::new()
        .cmdlet("Set-Item")
        .arg("Path", path.as_path())
        .arg("Destination", path)
        .arg("Id", guid)
        .arg("Time", timestamp)
        .positional(label)
        .finish()
        .build();
    assert_ps_args(
        &command,
        &[
            "Set-Item",
            "-Path",
            QUOTED_WINDOWS_PATH,
            "-Destination",
            QUOTED_WINDOWS_PATH,
            "-Id",
            &format!("'{SAMPLE_GUID_STR}'"),
            "-Time",
            &format!("'{SAMPLE_TIMESTAMP_STR}'"),
            "'a''$(value)'",
        ],
    );
}

// Test: Build positional arguments from empty, multiline, and Unicode data.
// Expected: Full argument bytes retain whitespace and Unicode, double every
// ASCII apostrophe, and never split data into additional arguments.
#[test]
fn literal_argument_boundaries_preserve_empty_multiline_and_unicode_data() {
    for (input, expected) in [
        ("", "''"),
        ("''a'''", "'''''a'''''''"),
        (" \t\r\n$env:PATH`n ", "' \t\r\n$env:PATH`n '"),
        ("雪🙂'été\nline", "'雪🙂''été\nline'"),
    ] {
        let command = PowerShellBuilder::new()
            .cmdlet("Write-Output")
            .positional(input)
            .finish()
            .build();
        assert_ps_args(&command, &["Write-Output", expected]);
    }
}

// Test: Snapshot borrowed data, reuse a collection, and build independent
// commands.
// Expected: Later source mutation and peer construction cannot change either
// command's literal arguments or add a second quoting layer.
#[test]
fn owned_snapshots_and_reused_collections_preserve_independent_commands() {
    let mut label = String::from("before'$(value)");
    let saved = Value::new(&label);
    let entries = HashTable::new([("label", &saved)]);
    let first = PowerShellBuilder::new()
        .cmdlet("Write-Output")
        .positional(&entries)
        .finish()
        .build();
    label.clear();
    label.push_str("after");
    let second = PowerShellBuilder::new()
        .cmdlet("Write-Output")
        .positional(&entries)
        .positional(label)
        .finish()
        .build();
    assert_ps_args(&first, &["Write-Output", "@{'label'='before''$(value)'}"]);
    assert_ps_args(
        &second,
        &["Write-Output", "@{'label'='before''$(value)'}", "'after'"],
    );
}

// Test: Pass an ordinary string containing a typographic right apostrophe.
// Expected: The apostrophe is doubled because PowerShell also recognizes it
// as a single-quote delimiter, preserving the complete literal value.
//
// IGNORED: Reproduced enabled: the builder leaves U+2019 undoubled.
// PowerShell 7.6.10 rejects that literal with
// TerminatorExpectedAtEndOfString.
#[test]
#[ignore = "product bug: typographic apostrophes terminate quoted string values"]
fn typographic_apostrophes_remain_inside_literal_arguments() {
    let input = format!("user{TYPOGRAPHIC_RIGHT_APOSTROPHE}s");
    let expected = format!("'user{TYPOGRAPHIC_RIGHT_APOSTROPHE}{TYPOGRAPHIC_RIGHT_APOSTROPHE}s'");
    let command = PowerShellBuilder::new()
        .cmdlet("Write-Output")
        .positional(input)
        .finish()
        .build();
    assert_ps_args(&command, &["Write-Output", &expected]);
}
