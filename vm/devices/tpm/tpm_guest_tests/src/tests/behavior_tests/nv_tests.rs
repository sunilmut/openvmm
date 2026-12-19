// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests scripted TPM NV operations, attestation report retrieval, and AK
//! certificate retries.

use super::*;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::Arc;
use test_with_tracing::test;
use tpm_lib::TpmEngineError;
use tpm_protocol::tpm20proto::AlgIdEnum;
use tpm_protocol::tpm20proto::CommandCodeEnum;
use tpm_protocol::tpm20proto::MAX_DIGEST_BUFFER_SIZE;
use tpm_protocol::tpm20proto::ResponseCode;
use tpm_protocol::tpm20proto::SessionTagEnum;
use tpm_protocol::tpm20proto::TPM20_RS_PW;

const READ_PUBLIC: u32 = CommandCodeEnum::NV_ReadPublic as u32;
const UNDEFINE: u32 = CommandCodeEnum::NV_UndefineSpace as u32;
const DEFINE: u32 = CommandCodeEnum::NV_DefineSpace as u32;
const WRITE: u32 = CommandCodeEnum::NV_Write as u32;
const READ: u32 = CommandCodeEnum::NV_Read as u32;
const TPM_ST_NO_SESSIONS: u16 = SessionTagEnum::NoSessions as u16;
const TPM_ST_SESSIONS: u16 = SessionTagEnum::Sessions as u16;
const TPM_RC_SUCCESS: u32 = ResponseCode::Success as u32;
const TPM_RC_HANDLE_1: u32 = 0x018b;
const TPM_HEADER_SIZE: usize = 10;
const NV_READ_WIRE_LEN: u32 = 35;
const NV_READ_PUBLIC_WIRE_LEN: u32 = 14;
const NV_PUBLIC_HEADER_SIZE: u16 = 14;
const PW_AUTH_AREA_SIZE: u32 = 9;
const TEST_NV_INDEX: u32 = 0x0150_0016;
const EXISTING_NV_SIZE: usize = 7;
const SAMPLE_FILL_BYTE: u8 = 0x91;
const REPORT_FILL_BYTE: u8 = 0x31;
const SAMPLE_BINARY_DATA: [u8; 4] = [0x00, 0x91, 0x20, 0xff];
const AK_CERT_SAMPLE: [u8; 4] = [0x00, 0x91, 0xff, 0x00];
const GUEST_INPUT_LEN: usize = GUEST_INPUT_SIZE as usize;
const OWNER_AUTH: [u8; 4] = TPM20_RH_OWNER.0.get().to_be_bytes();
const PW_SESSION_HANDLE: [u8; 4] = TPM20_RS_PW.0.get().to_be_bytes();
type Step = (u32, Vec<u8>);

#[derive(Default)]
struct State {
    steps: VecDeque<Step>,
    commands: Vec<Vec<u8>>,
}
struct Script(Arc<Mutex<State>>);
impl TpmEngine for Script {
    fn execute_command(
        &mut self,
        command: &mut [u8],
        response: &mut [u8],
    ) -> Result<(), TpmEngineError> {
        let mut state = self.0.lock();
        let (expected, reply) = state.steps.pop_front().expect("unexpected TPM command");
        assert_eq!(
            u32::from_be_bytes(command[2..6].try_into().unwrap()) as usize,
            command.len()
        );
        assert_eq!(
            u32::from_be_bytes(command[6..10].try_into().unwrap()),
            expected
        );
        state.commands.push(command.to_vec());
        response.fill(0);
        response[..reply.len()].copy_from_slice(&reply);
        Ok(())
    }
    fn command_response_buffer_size(&self) -> usize {
        tpm_lib::TPM_V185_BUFFER_SIZE
    }
    fn max_nv_index_size(&self) -> u16 {
        tpm_lib::TPM_V185_MAX_NV_INDEX_SIZE
    }
}
fn helper(steps: Vec<Step>) -> (TpmEngineHelper<Script>, Arc<Mutex<State>>) {
    let state = Arc::new(Mutex::new(State {
        steps: steps.into(),
        commands: Vec::new(),
    }));
    (TpmEngineHelper::new(Script(state.clone())), state)
}
fn reply(tag: u16, status: u32, body: &[u8]) -> Vec<u8> {
    [
        tag.to_be_bytes().as_slice(),
        &((TPM_HEADER_SIZE + body.len()) as u32).to_be_bytes(),
        &status.to_be_bytes(),
        body,
    ]
    .concat()
}
fn success() -> Vec<u8> {
    reply(TPM_ST_SESSIONS, TPM_RC_SUCCESS, &[])
}
fn failure() -> Vec<u8> {
    reply(TPM_ST_NO_SESSIONS, TPM_RC_HANDLE_1, &[])
}
fn public(index: u32, size: usize) -> Vec<u8> {
    let body = [
        NV_PUBLIC_HEADER_SIZE.to_be_bytes().as_slice(),
        &index.to_be_bytes(),
        &(AlgIdEnum::SHA256 as u16).to_be_bytes(),
        &[0; 4],
        &[0; 2],
        &(size as u16).to_be_bytes(),
        &[0; 2],
    ]
    .concat();
    reply(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, &body)
}
fn data(bytes: &[u8]) -> Vec<u8> {
    let body = [
        ((2 + bytes.len()) as u32).to_be_bytes().as_slice(),
        &(bytes.len() as u16).to_be_bytes(),
        bytes,
        &[0; 5],
    ]
    .concat();
    reply(TPM_ST_SESSIONS, TPM_RC_SUCCESS, &body)
}
fn reads(index: u32, bytes: &[u8]) -> Vec<Step> {
    let mut steps = vec![(READ_PUBLIC, public(index, bytes.len()))];
    steps.extend(
        bytes
            .chunks(MAX_DIGEST_BUFFER_SIZE)
            .map(|chunk| (READ, data(chunk))),
    );
    steps
}
fn assert_consumed(state: &Arc<Mutex<State>>) {
    assert!(state.lock().steps.is_empty());
}
fn assert_tpm_failure(error: Box<dyn Error>) {
    assert!(matches!(
        error.downcast_ref::<tpm_lib::TpmCommandError>(),
        Some(tpm_lib::TpmCommandError::TpmCommandFailed {
            response_code: TPM_RC_HANDLE_1
        })
    ));
}

fn attestation_steps(existing: bool, payload: &[u8], report: &[u8]) -> Vec<Step> {
    let probe = if existing {
        public(NV_INDEX_GUEST_INPUT, GUEST_INPUT_LEN)
    } else {
        failure()
    };
    let mut steps = vec![(READ_PUBLIC, probe)];
    if !existing {
        steps.push((DEFINE, success()));
    }
    steps.push((WRITE, success()));
    steps.extend(reads(NV_INDEX_GUEST_INPUT, payload));
    steps.extend(reads(NV_INDEX_ATTESTATION_REPORT, report));
    steps
}

fn expected_nv_read_public_wire(index: u32) -> Vec<u8> {
    [
        TPM_ST_NO_SESSIONS.to_be_bytes().as_slice(),
        &NV_READ_PUBLIC_WIRE_LEN.to_be_bytes(),
        &READ_PUBLIC.to_be_bytes(),
        &index.to_be_bytes(),
    ]
    .concat()
}

fn expected_nv_read_wire(index: u32, size: u16, offset: u16) -> Vec<u8> {
    [
        TPM_ST_SESSIONS.to_be_bytes().as_slice(),
        &NV_READ_WIRE_LEN.to_be_bytes(),
        &READ.to_be_bytes(),
        &OWNER_AUTH,
        &index.to_be_bytes(),
        &PW_AUTH_AREA_SIZE.to_be_bytes(),
        &PW_SESSION_HANDLE,
        &[0; 5],
        &size.to_be_bytes(),
        &offset.to_be_bytes(),
    ]
    .concat()
}

fn redefine_write_read_steps(index: u32, existing_size: usize, bytes: &[u8]) -> Vec<Step> {
    let mut steps = vec![
        (READ_PUBLIC, public(index, existing_size)),
        (UNDEFINE, success()),
        (DEFINE, success()),
        (WRITE, success()),
    ];
    steps.extend(reads(index, bytes));
    steps
}

// Test: Redefine an existing NV index, write binary bytes, and verify them
// through handle_nv_read.
// Expected: Commands run in order with owner authorization, exact index/size,
// payload bytes, and offset zero.
#[test]
fn nv_define_write_and_read_preserve_owner_index_and_binary_data() {
    let (mut h, state) = helper(redefine_write_read_steps(
        TEST_NV_INDEX,
        EXISTING_NV_SIZE,
        &SAMPLE_BINARY_DATA,
    ));
    handle_nv_define(&mut h, TEST_NV_INDEX, SAMPLE_BINARY_DATA.len() as u16).unwrap();
    handle_nv_write(&mut h, TEST_NV_INDEX, &SAMPLE_BINARY_DATA).unwrap();
    handle_nv_read(&mut h, TEST_NV_INDEX, Some(&SAMPLE_BINARY_DATA)).unwrap();
    assert_consumed(&state);
    let cmds = &state.lock().commands;
    let idx = TEST_NV_INDEX.to_be_bytes();
    assert_eq!(&cmds[0][10..14], &idx);
    for pos in [1, 3, 5] {
        assert_eq!(&cmds[pos][10..14], &OWNER_AUTH);
        assert_eq!(&cmds[pos][14..18], &idx);
    }
    let def = &cmds[2];
    assert_eq!(&def[def.len() - 14..def.len() - 10], &idx);
    assert_eq!(&def[def.len() - 2..], &[0, SAMPLE_BINARY_DATA.len() as u8]);
    assert_eq!(&cmds[3][31..], &[0, 4, 0, 0x91, 0x20, 0xff, 0, 0]);
    assert_eq!(&cmds[5][cmds[5].len() - 4..], &[0, 4, 0, 0]);
}

// Test: Read empty and nonempty NV indices, compare mismatched expected data,
// and fail public metadata lookup.
// Expected: Empty indices need no read, optional comparison stays optional,
// and mismatch/missing errors retain context.
#[test]
fn nv_reads_distinguish_empty_optional_mismatch_and_missing_data() {
    let mut steps = reads(TEST_NV_INDEX, &[]);
    steps.extend(reads(TEST_NV_INDEX, &[SAMPLE_FILL_BYTE; 4]));
    steps.extend(reads(TEST_NV_INDEX, &[SAMPLE_FILL_BYTE; 4]));
    steps.push((READ_PUBLIC, failure()));
    let (mut helper, state) = helper(steps);
    handle_nv_read(&mut helper, TEST_NV_INDEX, Some(&[])).unwrap();
    handle_nv_read(&mut helper, TEST_NV_INDEX, None).unwrap();
    let error =
        handle_nv_read(&mut helper, TEST_NV_INDEX, Some(&[SAMPLE_FILL_BYTE; 3])).unwrap_err();
    assert!(error.to_string().contains("got 4 bytes, expected 3 bytes"));
    let error = read_nv_index(&mut helper, TEST_NV_INDEX).unwrap_err();
    assert!(error.to_string().contains("NV index 0x1500016 not found"));
    assert_consumed(&state);
}

// Test: Define an absent index and inject failures into undefine, define,
// write, and read commands.
// Expected: An absent probe falls through to define; failed commands return
// their TPM error without sending later commands.
#[test]
fn nv_command_failures_stop_without_sending_followup_commands() {
    let (mut h, state) = helper(vec![(READ_PUBLIC, failure()), (DEFINE, success())]);
    handle_nv_define(&mut h, TEST_NV_INDEX, 4).unwrap();
    assert_consumed(&state);
    let (mut h, state) = helper(vec![
        (READ_PUBLIC, public(TEST_NV_INDEX, 4)),
        (UNDEFINE, failure()),
    ]);
    assert_tpm_failure(handle_nv_define(&mut h, TEST_NV_INDEX, 4).unwrap_err());
    assert_consumed(&state);
    let (mut h, state) = helper(vec![(READ_PUBLIC, failure()), (DEFINE, failure())]);
    assert_tpm_failure(handle_nv_define(&mut h, TEST_NV_INDEX, 4).unwrap_err());
    assert_consumed(&state);
    let (mut h, state) = helper(vec![(WRITE, failure())]);
    assert_tpm_failure(handle_nv_write(&mut h, TEST_NV_INDEX, &[SAMPLE_FILL_BYTE]).unwrap_err());
    assert_consumed(&state);
    let (mut h, state) = helper(vec![
        (READ_PUBLIC, public(TEST_NV_INDEX, 4)),
        (READ, failure()),
    ]);
    assert_tpm_failure(read_nv_index(&mut h, TEST_NV_INDEX).unwrap_err());
    assert_consumed(&state);
}

// Test: Request attestation when guest-input index is absent vs existing with
// an oversize report.
// Expected: Absent index is defined at 64 bytes and returns exact report;
// oversize report is rejected.
#[test]
fn attestation_allocates_only_when_needed_and_bounds_report_data() {
    let payload = [SAMPLE_FILL_BYTE; GUEST_INPUT_LEN];
    for (existing, len) in [(false, 20), (true, MAX_ATTESTATION_READ_SIZE + 1)] {
        let report = vec![REPORT_FILL_BYTE; len];
        let (mut h, state) = helper(attestation_steps(existing, &payload, &report));
        let res = handle_report(&mut h, &payload);
        if existing {
            let msg = res.unwrap_err().to_string();
            assert!(msg.contains("exceeds maximum 2900 bytes"));
        } else {
            assert_eq!(res.unwrap(), report);
            let def = &state.lock().commands[1];
            assert_eq!(&def[def.len() - 2..], &GUEST_INPUT_SIZE.to_be_bytes());
        }
        assert_consumed(&state);
        let write = &state.lock().commands[if existing { 1 } else { 2 }];
        assert_eq!(&write[14..18], &NV_INDEX_GUEST_INPUT.to_be_bytes());
        assert_eq!(
            (&write[31..33], &write[33..33 + GUEST_INPUT_LEN]),
            (&GUEST_INPUT_SIZE.to_be_bytes()[..], &payload[..])
        );
    }
}

// Test: Read AK cert with no expectation, matching expectation, mismatch,
// missing index, and oversize data.
// Expected: Matching data returns verbatim; mismatch, read failure, and
// oversize errors are distinct.
#[test]
fn ak_certificate_comparison_and_size_bounds_are_enforced() {
    let mut steps = reads(NV_INDEX_AK_CERT, &AK_CERT_SAMPLE);
    steps.extend(reads(NV_INDEX_AK_CERT, &AK_CERT_SAMPLE));
    steps.extend(reads(NV_INDEX_AK_CERT, &AK_CERT_SAMPLE));
    steps.push((READ_PUBLIC, failure()));
    steps.extend(reads(
        NV_INDEX_AK_CERT,
        &vec![SAMPLE_FILL_BYTE; MAX_NV_READ_SIZE + 1],
    ));
    let (mut h, state) = helper(steps);
    assert_eq!(handle_ak_cert(&mut h, None, 0).unwrap(), AK_CERT_SAMPLE);
    assert_eq!(
        handle_ak_cert(&mut h, Some(&AK_CERT_SAMPLE), 0).unwrap(),
        AK_CERT_SAMPLE
    );
    let e1 = handle_ak_cert(&mut h, Some(b"different"), 0)
        .unwrap_err()
        .to_string();
    let e2 = handle_ak_cert(&mut h, None, 0).unwrap_err().to_string();
    let e3 = handle_ak_cert(&mut h, None, 0).unwrap_err().to_string();
    assert!(e1.contains("did not match"));
    assert!(e2.contains("Failed to read AK certificate"));
    assert!(e3.contains("exceeds maximum 4096 bytes"));
    assert_consumed(&state);
}

// Test: Retry AK certificate retrieval after an initial content mismatch and
// after a transient read failure.
// Expected: Both retries succeed and return only the later matching
// certificate bytes.
#[test]
fn ak_certificate_retries_recover_from_mismatch_and_transient_failure() {
    let mut steps = reads(NV_INDEX_AK_CERT, b"old");
    steps.extend(reads(NV_INDEX_AK_CERT, b"new"));
    steps.push((READ_PUBLIC, failure()));
    steps.extend(reads(NV_INDEX_AK_CERT, b"recovered"));
    let (mut h, state) = helper(steps);
    assert_eq!(handle_ak_cert(&mut h, Some(b"new"), 1).unwrap(), b"new");
    assert_eq!(
        handle_ak_cert(&mut h, Some(b"recovered"), 1).unwrap(),
        b"recovered"
    );
    assert_consumed(&state);
}

// Test: Read distinct binary chunks spanning two full TPM transfers and a
// 3-byte tail.
// Expected: Wire requests encode exact chunk sizes/offsets and caller receives
// all bytes in order.
#[test]
fn nv_multichunk_read_preserves_full_wire_requests_and_data_order() {
    let chunk = MAX_DIGEST_BUFFER_SIZE;
    let bytes: Vec<u8> = (0..2 * chunk + 3)
        .map(|o| ((o * 37 + o / chunk) % 256) as u8)
        .collect();
    let (mut h, state) = helper(reads(TEST_NV_INDEX, &bytes));
    assert_eq!(read_nv_index(&mut h, TEST_NV_INDEX).unwrap(), bytes);
    assert_consumed(&state);
    let cmds = &state.lock().commands;
    assert_eq!(
        (cmds.len(), cmds[0].as_slice()),
        (4, expected_nv_read_public_wire(TEST_NV_INDEX).as_slice())
    );
    let chunks = [
        (chunk as u16, 0u16),
        (chunk as u16, chunk as u16),
        (3, (2 * chunk) as u16),
    ];
    for (cmd, (size, offset)) in cmds[1..].iter().zip(chunks) {
        assert_eq!(*cmd, expected_nv_read_wire(TEST_NV_INDEX, size, offset));
    }
}

fn assert_stage_error(op: u32, failed: usize, err: Box<dyn Error>) {
    match (op, failed) {
        (READ_PUBLIC, 2) => {
            assert_eq!(
                err.to_string(),
                format!("NV index {NV_INDEX_GUEST_INPUT:#x} not found")
            )
        }
        (READ_PUBLIC, _) => assert_eq!(
            err.to_string(),
            format!("NV index {NV_INDEX_ATTESTATION_REPORT:#x} not found")
        ),
        _ => assert_tpm_failure(err),
    }
}

// Test: Fail each attestation report stage after preceding mock operations
// succeed, plus define failure.
// Expected: Original TPM error or missing-index context surfaces and no later
// stage runs.
#[test]
fn report_failures_stop_at_each_protocol_stage() {
    let payload = [SAMPLE_FILL_BYTE; GUEST_INPUT_LEN];
    let stages = attestation_steps(true, &payload, b"done");
    for failed in 1..stages.len() {
        let mut steps = stages[..failed].to_vec();
        steps.push((stages[failed].0, failure()));
        let (mut h, state) = helper(steps);
        let err = handle_report(&mut h, &payload).unwrap_err();
        assert_stage_error(stages[failed].0, failed, err);
        assert_consumed(&state);
        assert_eq!(state.lock().commands.len(), failed + 1);
    }
    let (mut h, state) = helper(vec![(READ_PUBLIC, failure()), (DEFINE, failure())]);
    assert_tpm_failure(handle_report(&mut h, &payload).unwrap_err());
    assert_eq!(state.lock().commands.len(), 2);
}
