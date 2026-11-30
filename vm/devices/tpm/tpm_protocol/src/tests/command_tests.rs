// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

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

// Test: Serialize startup/self-test/clear/change-seed/NV-undefine commands and
//       validate fixed replies plus every truncation.
// Expected: Opcode, hierarchy, auth and boolean/startup parameters are exact;
//       short, wrong-tag and undersized-success reply headers are rejected.
#[test]
fn fixed_commands_and_replies_match_wire_contracts() {
    let common = [0x40, 0, 0, 1, 0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0];
    for flag in [false, true] {
        let mut body = common.to_vec();
        body.push(u8::from(flag));
        assert_eq!(
            ClearControlCmd::new(
                SessionTagEnum::Sessions.into(),
                TPM20_RH_OWNER,
                auth(),
                flag
            )
            .as_bytes(),
            expected_command(0x127, &body)
        );
        assert_eq!(
            SelfTestCmd::new(SessionTagEnum::Sessions.into(), flag).as_bytes(),
            expected_command(0x143, &[u8::from(flag)])
        );
    }
    for (startup, value) in [(StartupType::Clear, 0), (StartupType::State, 1)] {
        assert_eq!(
            StartupCmd::new(SessionTagEnum::Sessions.into(), startup).as_bytes(),
            expected_command(0x144, &[0, value])
        );
    }
    assert_eq!(
        ClearCmd::new(SessionTagEnum::Sessions.into(), TPM20_RH_OWNER, auth()).as_bytes(),
        expected_command(0x126, &common)
    );
    for code in [CommandCodeEnum::ChangeEPS, CommandCodeEnum::ChangePPS] {
        assert_eq!(
            ChangeSeedCmd::new(
                SessionTagEnum::Sessions.into(),
                TPM20_RH_OWNER,
                auth(),
                code
            )
            .as_bytes(),
            expected_command(code as u32, &common)
        );
    }
    let mut body = common[..4].to_vec();
    body.extend_from_slice(&[1, 0x40, 0, 2]);
    body.extend_from_slice(&common[4..]);
    assert_eq!(
        NvUndefineSpaceCmd::new(
            SessionTagEnum::Sessions.into(),
            TPM20_RH_OWNER,
            auth(),
            0x01400002
        )
        .as_bytes(),
        expected_command(0x122, &body)
    );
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

// Test: Encode/decode PCR banks with every bitmap length, list counts zero
//       through five, over-limit lists and truncated list elements.
// Expected: IDs/bitmaps/counts survive without padding leakage; invalid counts,
//       bitmap sizes and truncation fail; commands contain the requested list.
#[test]
fn pcr_selection_lists_enforce_limits_and_preserve_wire_data() {
    let selections: Vec<_> = (0..5)
        .map(|index| PcrSelection {
            hash: AlgIdEnum::SHA256.into(),
            size_of_select: index % 4,
            bitmap: [0x81, 0x42, 0x24],
        })
        .collect();
    for selection in &selections {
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
    assert!(PcrSelection::deserialize(&[0, 11, 4, 0, 0, 0, 0]).is_none());
    for count in 0..=5 {
        let list = TpmlPcrSelection::new(&selections[..count]).unwrap();
        let mut expected = (count as u32).to_be_bytes().to_vec();
        for selection in &selections[..count] {
            expected.extend_from_slice(&selection.serialize());
        }
        assert_eq!(list.serialize(), expected);
        assert_eq!(list.payload_size(), expected.len());
        assert_eq!(
            TpmlPcrSelection::deserialize(&expected)
                .unwrap()
                .serialize(),
            expected
        );
        for len in 0..expected.len() {
            assert!(TpmlPcrSelection::deserialize(&expected[..len]).is_none());
        }
        let command = PcrAllocateCmd::new(
            SessionTagEnum::Sessions.into(),
            TPM20_RH_OWNER,
            auth(),
            &selections[..count],
        )
        .unwrap();
        let mut body = vec![0x40, 0, 0, 1, 0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0];
        body.extend_from_slice(&expected);
        assert_eq!(command.serialize(), expected_command(0x12b, &body));
        assert_eq!(command.payload_size(), 10 + body.len());
    }
    let too_many = [selections[0]; 6];
    assert!(matches!(
        TpmlPcrSelection::new(&too_many),
        Err(InvalidInput::PcrSelectionsLengthTooLong(6, 5))
    ));
    assert!(matches!(
        PcrAllocateCmd::new(
            SessionTagEnum::Sessions.into(),
            TPM20_RH_OWNER,
            auth(),
            &too_many
        ),
        Err(TpmProtoError::PcrAllocatePcrAllocation(
            InvalidInput::PcrSelectionsLengthTooLong(6, 5)
        ))
    ));
    assert!(TpmlPcrSelection::deserialize(&[0, 0, 0, 6]).is_none());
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

// Test: Build context flush/eviction and public/NV read commands using distinct
//       handles and nonzero ranges, and validate context success/failure replies.
// Expected: Opcodes, hierarchy/object/index ordering, authorization length and
//       read range match independent wire vectors; short replies return errors.
#[test]
fn context_and_public_commands_preserve_handles_and_reply_errors() {
    let object = ReservedHandle(0x80112233.into());
    assert_eq!(
        FlushContextCmd::new(object).as_bytes(),
        [0x80, 1, 0, 0, 0, 14, 0, 0, 1, 0x65, 0x80, 0x11, 0x22, 0x33]
    );
    assert_eq!(
        ReadPublicCmd::new(SessionTagEnum::NoSessions.into(), object).as_bytes(),
        [0x80, 1, 0, 0, 0, 14, 0, 0, 1, 0x73, 0x80, 0x11, 0x22, 0x33]
    );
    assert_eq!(
        NvReadPublicCmd::new(SessionTagEnum::NoSessions.into(), 0x01401234).as_bytes(),
        [0x80, 1, 0, 0, 0, 14, 0, 0, 1, 0x69, 1, 0x40, 0x12, 0x34]
    );
    let evict_body = [
        0x40, 0, 0, 1, 0x80, 0x11, 0x22, 0x33, 0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0, 0x81,
        0x55, 0x66, 0x77,
    ];
    assert_eq!(
        EvictControlCmd::new(
            SessionTagEnum::Sessions.into(),
            TPM20_RH_OWNER,
            object,
            auth(),
            ReservedHandle(0x81556677.into()),
        )
        .as_bytes(),
        expected_command(0x120, &evict_body)
    );
    let read_body = [
        0x40, 0, 0, 1, 1, 0x40, 0x12, 0x34, 0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0, 0x12, 0x34,
        0xab, 0xcd,
    ];
    assert_eq!(
        NvReadCmd::new(
            SessionTagEnum::Sessions.into(),
            TPM20_RH_OWNER,
            0x01401234,
            auth(),
            0x1234,
            0xabcd,
        )
        .as_bytes(),
        expected_command(0x14e, &read_body)
    );
    header_only_reply::<FlushContextCmd>();
    header_only_reply::<EvictControlCmd>();
}
