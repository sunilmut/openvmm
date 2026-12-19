// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests CLI argument parsing, configuration validation, and guest-input
//! payload construction.

use super::*;
use test_with_tracing::test;

mod nv_tests;
mod report_tests;

const EXPECTED_NV_INDEX: u32 = 0x0150_0016;
const SAMPLE_BINARY_PAYLOAD: [u8; 3] = [0x00, 0x91, 0xff];
const SAMPLE_SHORT_PAYLOAD: [u8; 2] = [0x00, 0xff];
const SAMPLE_MIXED_CASE_PAYLOAD: [u8; 4] = [0x00, 0x91, 0xab, 0xff];
const GUEST_INPUT_FILL_BYTE: u8 = 0x91;
const GUEST_INPUT_LEN: usize = GUEST_INPUT_SIZE as usize;

fn config(args: &[&str]) -> Result<Config, String> {
    config_from_cli(
        Cli::try_parse_from(std::iter::once("tpm_guest_tests").chain(args.iter().copied()))
            .unwrap(),
    )
}

const BAD_HEX_CASES: [(&[&str], &str); 4] = [
    (
        &["ak_cert", "--expected-data-hex", "0"],
        "--expected-data-hex",
    ),
    (&["report", "--user-data-hex", "q0"], "--user-data-hex"),
    (
        &["nv_write", "--index", "1", "--data-hex", "0q"],
        "--data-hex",
    ),
    (
        &["nv_read", "--index", "1", "--expected-data-hex", "q0"],
        "--expected-data-hex",
    ),
];

const AK_ARGS: [&str; 7] = [
    "ak_cert",
    "--expected-data",
    "cert",
    "--retry",
    "3",
    "--output-file",
    "cert.bin",
];
const REPORT_ARGS: [&str; 4] = [
    "report",
    "--user-data",
    "guest-input",
    "--show-runtime-claims",
];

// Test: Parse ak_cert and report CLI options into the runner Config.
// Expected: Expected data, retries, output path, user data (text and hex),
// and flags match exactly.
#[test]
fn ak_cert_and_report_cli_options_preserve_arguments() {
    let ak = config(&AK_ARGS).unwrap();
    assert!(ak.ak_cert && !ak.report && ak.ak_cert_retry_attempts == 3);
    assert_eq!(ak.ak_cert_expected.as_deref(), Some(&b"cert"[..]));
    assert_eq!(ak.ak_cert_output_file, Some(PathBuf::from("cert.bin")));
    let rep = config(&REPORT_ARGS).unwrap();
    assert!(rep.report && rep.show_runtime_claims && !rep.ak_cert);
    assert_eq!(rep.user_data.as_deref(), Some(&b"guest-input"[..]));
    let hex_rep = config(&["report", "--user-data-hex", "0x0091ff"]).unwrap();
    assert_eq!(
        hex_rep.user_data.as_deref(),
        Some(&SAMPLE_BINARY_PAYLOAD[..])
    );
}

// Test: Parse nv_define, nv_write, and nv_read CLI options into Config.
// Expected: Indices, sizes, binary payloads, and optional expected bytes are
// preserved exactly.
#[test]
fn nv_cli_options_preserve_indices_sizes_and_payloads() {
    let def_args = ["nv_define", "--index", "0x1500016", "--size", "65535"];
    let def = config(&def_args).unwrap().nv_define.unwrap();
    assert_eq!((def.index, def.size), (EXPECTED_NV_INDEX, u16::MAX));
    let wr_args = ["nv_write", "--index", "1500016", "--data-hex", "0091ff"];
    let wr = config(&wr_args).unwrap().nv_write.unwrap();
    assert_eq!(wr.index, EXPECTED_NV_INDEX);
    assert_eq!(wr.data, SAMPLE_BINARY_PAYLOAD);
    let rd_args = [
        "nv_read",
        "--index",
        "1500016",
        "--expected-data-hex",
        "0x00ff",
    ];
    let rd = config(&rd_args).unwrap().nv_read.unwrap();
    assert_eq!(rd.index, EXPECTED_NV_INDEX);
    assert_eq!(rd.expected.as_deref(), Some(&SAMPLE_SHORT_PAYLOAD[..]));
    let opt = config(&["nv_read", "--index", "1500016"]).unwrap();
    assert!(opt.nv_read.unwrap().expected.is_none());
}

// Test: Supply malformed hex flags to CLI subcommands and test valid hex and
// index parsers.
// Expected: Bad hex fails with the offending option name; valid trimmed hex
// and max index parse cleanly.
#[test]
fn malformed_hex_flags_report_option_and_valid_parsers_succeed() {
    for (args, option) in BAD_HEX_CASES {
        assert!(config(args).unwrap_err().contains(option));
    }
    let parsed = parse_hex_bytes(" 0x0091aBff ").unwrap();
    assert_eq!(parsed, SAMPLE_MIXED_CASE_PAYLOAD);
    assert!(parse_hex_bytes("").unwrap().is_empty());
    assert_eq!(parse_nv_index(" 0xffffffff ").unwrap(), u32::MAX);
}

// Test: Supply conflicting text/hex flags, out-of-range NV indices/sizes, and
// zero retry count.
// Expected: Clap rejects every invalid invocation before constructing Config
// or touching TPM I/O.
#[test]
fn conflicting_and_out_of_range_cli_flags_are_rejected() {
    let cases: [&[&str]; 6] = [
        &[
            "ak_cert",
            "--expected-data",
            "a",
            "--expected-data-hex",
            "61",
        ],
        &["report", "--user-data", "a", "--user-data-hex", "61"],
        &["nv_read", "--index", "100000000"],
        &["nv_read", "--index", "invalid"],
        &["nv_define", "--index", "1", "--size", "65536"],
        &["ak_cert", "--retry", "0"],
    ];
    for args in cases {
        let iter = std::iter::once("tpm_guest_tests").chain(args.iter().copied());
        assert!(Cli::try_parse_from(iter).is_err());
    }
}

// Test: Build guest-input payloads at zero/short/exact capacity, oversize,
// and default timestamped input.
// Expected: Valid inputs are zero-padded to 64 bytes, 65 bytes fail, and
// default embeds a hex timestamp.
#[test]
fn guest_input_payload_preserves_binary_data_and_capacity() {
    for len in [0, 1, GUEST_INPUT_LEN - 1, GUEST_INPUT_LEN] {
        let input = vec![GUEST_INPUT_FILL_BYTE; len];
        let payload = build_guest_input_payload(Some(&input)).unwrap();
        assert_eq!(
            (payload.len(), &payload[..len]),
            (GUEST_INPUT_LEN, input.as_slice())
        );
        assert!(payload[len..].iter().all(|b| *b == 0));
    }
    let err = build_guest_input_payload(Some(&[GUEST_INPUT_FILL_BYTE; GUEST_INPUT_LEN + 1]))
        .unwrap_err()
        .to_string();
    assert!(err.contains("exceeds 64 byte guest input size"));
    let payload = build_guest_input_payload(None).unwrap();
    assert_eq!(
        (&payload[..16], &payload[32..]),
        (&b"tpm_guest_tests "[..], &[0; 32][..])
    );
    assert!(u64::from_str_radix(std::str::from_utf8(&payload[16..32]).unwrap(), 16).is_ok());
}
