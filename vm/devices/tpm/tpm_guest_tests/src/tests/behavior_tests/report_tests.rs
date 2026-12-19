// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests IGVM attestation report header validation and runtime-claims JSON
//! boundary enforcement.

use super::*;
use test_with_tracing::test;

type RequestMutator = fn(&mut IgvmAttestRequestBase);

const EMPTY_JSON_OBJECT: &[u8] = b"{}";
const MALFORMED_JSON: &[u8] = b"{";
const TRUNCATED_CLAIMS_JSON: &[u8] = br#"{"guest":1"#;
const CLOSING_BRACE: &[u8] = b"}";
const NV_ZERO_PADDING_LEN: usize = 32;

const HEADER_CORRUPTION_CASES: [(RequestMutator, &str); 8] = [
    (|r| r.header.version += 1, "unexpected header version"),
    (
        |r| r.header.signature ^= 1,
        "unexpected attestation signature",
    ),
    (
        |r| r.header.request_type += 1,
        "unexpected attestation request type",
    ),
    (
        |r| r.header.report_size = IGVM_REQUEST_BASE_SIZE as u32 - 1,
        "smaller than base request",
    ),
    (
        |r| r.header.report_size = IGVM_REQUEST_BASE_SIZE as u32 + 3,
        "bytes but only",
    ),
    (
        |r| r.request_data.version += 1,
        "unexpected attestation request version",
    ),
    (
        |r| r.request_data.data_size += 1,
        "attestation request data size mismatch",
    ),
    (
        |r| {
            r.request_data.variable_data_size = 1;
            r.request_data.data_size = IGVM_REQUEST_DATA_SIZE as u32 + 1;
        },
        "runtime claims extend beyond attestation report",
    ),
];

fn report(claims: &[u8], change: impl FnOnce(&mut IgvmAttestRequestBase)) -> Vec<u8> {
    let mut request = IgvmAttestRequestBase::new_zeroed();
    request.header.signature = IGVM_ATTESTATION_SIGNATURE;
    request.header.version = IGVM_ATTESTATION_VERSION;
    request.header.report_size = (IGVM_REQUEST_BASE_SIZE + claims.len()) as u32;
    request.header.request_type = IGVM_REQUEST_TYPE_AK_CERT;
    request.request_data.data_size = (IGVM_REQUEST_DATA_SIZE + claims.len()) as u32;
    request.request_data.version = IGVM_ATTEST_REQUEST_VERSION_1;
    request.request_data.variable_data_size = claims.len() as u32;
    change(&mut request);
    [request.as_bytes(), claims].concat()
}

fn assert_invalid_data(err: Box<dyn Error>, expected_substring: &str) {
    assert!(err.to_string().contains(expected_substring), "{err}");
    assert_eq!(
        err.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
}

// Test: Decode valid claims, empty claims, short buffers, and malformed JSON.
// Expected: Valid claims decode verbatim, empty returns None, and short or
// malformed payloads return InvalidData.
#[test]
fn runtime_claims_decode_valid_empty_and_reject_short_or_bad_json() {
    let expected = json!({"nested": {"enabled": true}, "data": [0, 145, 255], "text": "guest"});
    let claims = serde_json::to_vec(&expected).unwrap();
    assert_eq!(
        runtime_claims_json(&report(&claims, |_| {})).unwrap(),
        Some(expected)
    );
    assert_eq!(runtime_claims_json(&report(&[], |_| {})).unwrap(), None);
    for len in [0, IGVM_REQUEST_BASE_SIZE - 1] {
        let err = runtime_claims_json(&vec![0; len]).unwrap_err();
        assert_invalid_data(err, "smaller than base request size");
    }
    let err = runtime_claims_json(&report(MALFORMED_JSON, |_| {})).unwrap_err();
    assert_invalid_data(err, "failed to parse runtime claims JSON");
}

// Test: Corrupt each IGVM attestation header and request-data wire field,
// including an unsupported version with malformed JSON.
// Expected: Every invalid header or size returns InvalidData with its specific
// validation diagnostic before JSON parsing.
#[test]
fn runtime_claims_reject_corrupt_header_and_request_wire_fields() {
    for (change, msg) in HEADER_CORRUPTION_CASES {
        let err = runtime_claims_json(&report(EMPTY_JSON_OBJECT, change)).unwrap_err();
        assert_invalid_data(err, msg);
    }
    let unsupported = report(MALFORMED_JSON, |r| {
        r.request_data.version = IGVM_ATTEST_REQUEST_VERSION_1 + 1;
    });
    assert_invalid_data(
        runtime_claims_json(&unsupported).unwrap_err(),
        "unexpected attestation request version 2",
    );
}

// Test: Decode claims from an NV buffer containing bytes past the declared
// report.
// Expected: Padding cannot alter valid claims or complete truncated claims
// JSON.
#[test]
fn runtime_claims_respect_declared_report_boundary_with_nv_padding() {
    let mut buffer = report(br#"{"guest":"original"}"#, |_| {});
    buffer.extend_from_slice(br#"{"guest":"replacement"}"#);
    buffer.extend_from_slice(&[0; NV_ZERO_PADDING_LEN]);
    assert_eq!(
        runtime_claims_json(&buffer).unwrap(),
        Some(json!({"guest": "original"}))
    );
    let mut truncated = report(TRUNCATED_CLAIMS_JSON, |_| {});
    truncated.extend_from_slice(CLOSING_BRACE);
    assert_invalid_data(
        runtime_claims_json(&truncated).unwrap_err(),
        "failed to parse runtime claims JSON",
    );
}
