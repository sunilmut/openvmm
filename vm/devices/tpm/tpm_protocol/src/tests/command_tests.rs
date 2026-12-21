// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Fixed TPM commands, PCR selection lists, and context/public command tests.

use super::*;
use crate::tpm20proto::*;
use test_with_tracing::test;

pub(super) fn auth() -> common::CmdAuth {
    common::CmdAuth::new(TPM20_RS_PW, 0, 1, 0)
}

pub(super) fn expected_command(code: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x80, 2];
    bytes.extend_from_slice(&(10u32 + body.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&code.to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

const COMMON_OWNER_AUTH: [u8; 17] = [0x40, 0, 0, 1, 0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0];

fn fixed_reply<Command: TpmCommand>(size: usize) {
    let mut wire = vec![0; size];
    wire[..2].copy_from_slice(&[0x80, 2]);
    wire[2..6].copy_from_slice(&(size as u32).to_be_bytes());
    for len in 0..size {
        assert!(matches!(
            Command::base_validate_reply(&wire[..len], SessionTagEnum::Sessions),
            Err(ResponseValidationError::ResponseSizeTooSmall)
        ));
    }
    let (reply, success) = Command::base_validate_reply(&wire, SessionTagEnum::Sessions).unwrap();
    assert!(success);
    assert_eq!(reply.as_bytes(), wire);
    wire[1] = 1;
    assert!(matches!(
        Command::base_validate_reply(&wire, SessionTagEnum::Sessions),
        Err(ResponseValidationError::HeaderSessionTagMismatch {
            command_succeeded: true,
            ..
        })
    ));
    wire[1] = 2;
    wire[5] = (size - 1) as u8;
    assert!(matches!(
        Command::base_validate_reply(&wire, SessionTagEnum::Sessions),
        Err(ResponseValidationError::HeaderResponseSizeMismatch {
            command_succeeded: true,
            ..
        })
    ));
}

fn check_single_pcr_selection(selection: &PcrSelection) {
    let mut expected = vec![0, 11, selection.size_of_select];
    expected.extend_from_slice(&[0x81, 0x42, 0x24][..selection.size_of_select as usize]);
    assert_eq!(selection.serialize(), expected);
    assert_eq!(selection.payload_size(), expected.len());
    let parsed = PcrSelection::deserialize(&expected).unwrap();
    assert_eq!(parsed.serialize(), expected);
    assert!(
        parsed.bitmap[parsed.size_of_select as usize..]
            .iter()
            .all(|byte| *byte == 0)
    );
    for len in 0..expected.len() {
        assert!(PcrSelection::deserialize(&expected[..len]).is_none());
    }
}

fn check_pcr_selection_list(selections: &[PcrSelection]) {
    let list = TpmlPcrSelection::new(selections).unwrap();
    let mut expected = (selections.len() as u32).to_be_bytes().to_vec();
    for selection in selections {
        expected.extend_from_slice(&selection.serialize());
    }
    assert_eq!(list.serialize(), expected);
    assert_eq!(list.payload_size(), expected.len());
    let roundtrip = TpmlPcrSelection::deserialize(&expected).unwrap();
    assert_eq!(roundtrip.serialize(), expected);
    for len in 0..expected.len() {
        assert!(TpmlPcrSelection::deserialize(&expected[..len]).is_none());
    }
    let command = PcrAllocateCmd::new(
        SessionTagEnum::Sessions.into(),
        TPM20_RH_OWNER,
        auth(),
        selections,
    )
    .unwrap();
    let mut body = COMMON_OWNER_AUTH.to_vec();
    body.extend_from_slice(&expected);
    assert_eq!(command.serialize(), expected_command(0x12b, &body));
    assert_eq!(command.payload_size(), 10 + body.len());
}

fn header_only_reply<Command: TpmCommand>() {
    let mut wire = [0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0];
    for len in 0..wire.len() {
        assert!(matches!(
            Command::base_validate_reply(&wire[..len], SessionTagEnum::NoSessions),
            Err(ResponseValidationError::ResponseSizeTooSmall)
        ));
    }
    let (reply, succeeded) =
        Command::base_validate_reply(&wire, SessionTagEnum::NoSessions).unwrap();
    assert!(succeeded);
    assert_eq!(reply.as_bytes(), wire);
    wire[8..].copy_from_slice(&[1, 0x8b]);
    let (reply, succeeded) =
        Command::base_validate_reply(&wire, SessionTagEnum::NoSessions).unwrap();
    assert!(!succeeded);
    assert_eq!(reply.as_bytes(), wire);
}

fn owner_auth_with_handle(handle: [u8; 4], tail: &[u8]) -> Vec<u8> {
    [
        &COMMON_OWNER_AUTH[..4],
        &handle,
        &COMMON_OWNER_AUTH[4..],
        tail,
    ]
    .concat()
}

// Test: Serialize startup, self-test, clear, seed, and NV-undefine commands.
// Expected: Opcodes, hierarchies, auth, and flag wire encodings are exact.
#[test]
fn fixed_commands_match_wire_contracts() {
    let sess = SessionTagEnum::Sessions.into();
    for flag in [false, true] {
        let body = [&COMMON_OWNER_AUTH[..], &[u8::from(flag)]].concat();
        let cc = ClearControlCmd::new(sess, TPM20_RH_OWNER, auth(), flag);
        assert_eq!(cc.as_bytes(), expected_command(0x127, &body));
        let st = SelfTestCmd::new(sess, flag);
        assert_eq!(st.as_bytes(), expected_command(0x143, &[u8::from(flag)]));
    }
    for (startup, value) in [(StartupType::Clear, 0), (StartupType::State, 1)] {
        let cmd = StartupCmd::new(sess, startup);
        assert_eq!(cmd.as_bytes(), expected_command(0x144, &[0, value]));
    }
    let clear = ClearCmd::new(sess, TPM20_RH_OWNER, auth());
    assert_eq!(
        clear.as_bytes(),
        expected_command(0x126, &COMMON_OWNER_AUTH)
    );
    for code in [CommandCodeEnum::ChangeEPS, CommandCodeEnum::ChangePPS] {
        let seed = ChangeSeedCmd::new(sess, TPM20_RH_OWNER, auth(), code);
        assert_eq!(
            seed.as_bytes(),
            expected_command(code as u32, &COMMON_OWNER_AUTH)
        );
    }
    let undef = owner_auth_with_handle([1, 0x40, 0, 2], &[]);
    let cmd = NvUndefineSpaceCmd::new(sess, TPM20_RH_OWNER, auth(), 0x01400002);
    assert_eq!(cmd.as_bytes(), expected_command(0x122, &undef));
}

// Test: Validate fixed-size TPM replies against truncations, tags, and sizes.
// Expected: Exact replies succeed; short, wrong-tag, or small headers fail.
#[test]
fn fixed_replies_enforce_size_and_session_tags() {
    fixed_reply::<ClearControlCmd>(19);
    fixed_reply::<ClearCmd>(19);
    fixed_reply::<StartupCmd>(10);
    fixed_reply::<SelfTestCmd>(10);
    fixed_reply::<ChangeSeedCmd>(19);
    fixed_reply::<NvUndefineSpaceCmd>(10);
    fixed_reply::<NvDefineSpaceCmd>(10);
    fixed_reply::<NvWriteCmd>(10);
    fixed_reply::<PcrAllocateCmd>(32);
}

fn sample_pcr_selections() -> Vec<PcrSelection> {
    (0..5)
        .map(|index| PcrSelection {
            hash: AlgIdEnum::SHA256.into(),
            size_of_select: index % 4,
            bitmap: [0x81, 0x42, 0x24],
        })
        .collect()
}

// Test: Encode/decode PCR banks, list counts 0..=5, over-limit, and prefixes.
// Expected: Valid lists round-trip; bad sizes, counts, and prefixes fail.
#[test]
fn pcr_selection_lists_enforce_limits_and_preserve_wire_data() {
    let selections = sample_pcr_selections();
    for selection in &selections {
        check_single_pcr_selection(selection);
    }
    assert!(PcrSelection::deserialize(&[0, 11, 4, 0, 0, 0, 0]).is_none());
    for count in 0..=5 {
        check_pcr_selection_list(&selections[..count]);
    }
    let too_many = [selections[0]; 6];
    assert!(matches!(
        TpmlPcrSelection::new(&too_many),
        Err(InvalidInput::PcrSelectionsLengthTooLong(6, 5))
    ));
    let sess = SessionTagEnum::Sessions.into();
    let alloc = PcrAllocateCmd::new(sess, TPM20_RH_OWNER, auth(), &too_many);
    assert!(matches!(
        alloc,
        Err(TpmProtoError::PcrAllocatePcrAllocation(
            InvalidInput::PcrSelectionsLengthTooLong(6, 5)
        ))
    ));
    assert!(TpmlPcrSelection::deserialize(&[0, 0, 0, 6]).is_none());
}

// Test: Build context flush/eviction and public/NV read commands with handles.
// Expected: Opcodes, handles, auth, and ranges match; short replies fail.
#[test]
fn context_and_public_commands_preserve_handles_and_reply_errors() {
    let object = ReservedHandle(0x80112233.into());
    let no_sess = SessionTagEnum::NoSessions.into();
    let sess = SessionTagEnum::Sessions.into();
    assert_eq!(
        FlushContextCmd::new(object).as_bytes(),
        [0x80, 1, 0, 0, 0, 14, 0, 0, 1, 0x65, 0x80, 0x11, 0x22, 0x33]
    );
    assert_eq!(
        ReadPublicCmd::new(no_sess, object).as_bytes(),
        [0x80, 1, 0, 0, 0, 14, 0, 0, 1, 0x73, 0x80, 0x11, 0x22, 0x33]
    );
    assert_eq!(
        NvReadPublicCmd::new(no_sess, 0x01401234).as_bytes(),
        [0x80, 1, 0, 0, 0, 14, 0, 0, 1, 0x69, 1, 0x40, 0x12, 0x34]
    );
    let evict_body = owner_auth_with_handle([0x80, 0x11, 0x22, 0x33], &[0x81, 0x55, 0x66, 0x77]);
    let persistent = ReservedHandle(0x81556677.into());
    let evict = EvictControlCmd::new(sess, TPM20_RH_OWNER, object, auth(), persistent);
    assert_eq!(evict.as_bytes(), expected_command(0x120, &evict_body));
    let read_body = owner_auth_with_handle([1, 0x40, 0x12, 0x34], &[0x12, 0x34, 0xab, 0xcd]);
    let read = NvReadCmd::new(sess, TPM20_RH_OWNER, 0x01401234, auth(), 0x1234, 0xabcd);
    assert_eq!(read.as_bytes(), expected_command(0x14e, &read_body));
    header_only_reply::<FlushContextCmd>();
    header_only_reply::<EvictControlCmd>();
}
