// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::command_tests::{auth, expected_command};
use super::*;
use crate::tpm20proto::*;
use test_with_tracing::test;

const PUBLIC: &[u8] = &[
    0, 25, 0, 1, 0, 11, 0, 5, 4, 0x72, 0, 0, 0, 16, 0, 16, 8, 0, 0, 0, 0, 0, 0, 3, 0xaa, 0xbb, 0xcc,
];
const AUTH: &[u8] = &[0x40, 0, 0, 1, 0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0];

fn read_public_success_reply() -> Vec<u8> {
    let mut wire = vec![0x80, 1, 0, 0, 0, 46, 0, 0, 0, 0];
    wire.extend_from_slice(PUBLIC);
    wire.extend_from_slice(&[0, 2, 0xa1, 0xb2, 0, 3, 0xc3, 0xd4, 0xe5]);
    wire
}

// Test: Decode every strict prefix of an independently encoded read-public
//       success reply, including all lengths zero through nine.
// Expected: Incomplete headers, public areas and names return None; the public
//       command validator reports ResponseSizeTooSmall without panicking.
#[test]
fn read_public_rejects_all_truncated_success_prefixes() {
    let wire = read_public_success_reply();
    for len in 0..wire.len() {
        assert!(
            ReadPublicReply::deserialize(&wire[..len]).is_none(),
            "accepted prefix length {len}"
        );
        assert!(matches!(
            ReadPublicCmd::base_validate_reply(&wire[..len], SessionTagEnum::NoSessions),
            Err(ResponseValidationError::ResponseSizeTooSmall)
        ));
    }
}

// Test: Decode complete read-public success and header-only TPM failure replies,
//       then vary declared size, requested session tag and trailing input.
// Expected: Public bytes and TPM failure codes survive, invalid sizes/tags are
//       rejected, and trailing transport capacity does not change validation.
#[test]
fn read_public_success_and_failure_preserve_validation_contract() {
    let mut wire = read_public_success_reply();
    let (reply, succeeded) =
        ReadPublicCmd::base_validate_reply(&wire, SessionTagEnum::NoSessions).unwrap();
    assert!(succeeded);
    assert_eq!(reply.header.size.get(), 46);
    assert_eq!(reply.header.response_code.get(), 0);
    assert_eq!(reply.out_public.serialize(), PUBLIC);
    assert_eq!(reply.payload_size(), 46);
    assert!(matches!(
        ReadPublicCmd::base_validate_reply(&wire, SessionTagEnum::Sessions),
        Err(ResponseValidationError::HeaderSessionTagMismatch {
            response_session_tag: 0x8001,
            expected_session_tag: 0x8002,
            command_succeeded: true,
        })
    ));
    wire.extend_from_slice(&[0xde, 0xad]);
    let (reply, succeeded) =
        ReadPublicCmd::base_validate_reply(&wire, SessionTagEnum::NoSessions).unwrap();
    assert!(succeeded);
    assert_eq!(reply.out_public.serialize(), PUBLIC);
    for size in [9u32, 45, 47, u32::MAX] {
        wire[2..6].copy_from_slice(&size.to_be_bytes());
        assert!(ReadPublicReply::deserialize(&wire).is_none());
    }
    let failure = [0x80, 1, 0, 0, 0, 10, 0, 0, 1, 0x8b];
    for len in 0..failure.len() {
        assert!(ReadPublicReply::deserialize(&failure[..len]).is_none());
    }
    for session in [SessionTagEnum::NoSessions, SessionTagEnum::Sessions] {
        let (reply, succeeded) = ReadPublicCmd::base_validate_reply(&failure, session).unwrap();
        assert!(!succeeded);
        assert_eq!(reply.header.size.get(), 10);
        assert_eq!(reply.header.response_code.get(), 0x18b);
        assert_eq!(reply.out_public.size.get(), 0);
    }
}

// Test: Serialize import/load with independently encoded RSA public, duplicate
//       and seed data; parse every truncation of the no-inner-wrapper payload.
// Expected: Full commands retain size/opcode/auth and parameter order; parsing
//       keeps all buffers, synthesizes an empty key/NULL algorithm, and rejects
//       incomplete fields.
#[test]
fn import_and_load_preserve_object_buffers_and_wire_order() {
    let public = Tpm2bPublic::deserialize(PUBLIC).unwrap();
    assert_eq!(public.serialize(), PUBLIC);
    let empty = Tpm2bBuffer::new(&[]).unwrap();
    let duplicate = Tpm2bBuffer::new(&[1, 2, 3]).unwrap();
    let seed = Tpm2bBuffer::new(&[9, 8, 7, 6]).unwrap();
    let symmetric = TpmtSymDefObject::new(AlgIdEnum::NULL.into(), None, None);
    let import = ImportCmd::new(
        SessionTagEnum::Sessions.into(),
        TPM20_RH_OWNER,
        auth(),
        &empty,
        &public,
        &duplicate,
        &seed,
        &symmetric,
    );
    let mut body = AUTH.to_vec();
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(PUBLIC);
    body.extend_from_slice(&[0, 3, 1, 2, 3, 0, 4, 9, 8, 7, 6, 0, 16]);
    assert_eq!(import.serialize(), expected_command(0x156, &body));
    assert_eq!(import.payload_size(), body.len() + 10);
    let load = LoadCmd::new(
        SessionTagEnum::Sessions.into(),
        TPM20_RH_OWNER,
        auth(),
        &duplicate,
        &public,
    );
    let mut body = AUTH.to_vec();
    body.extend_from_slice(&[0, 3, 1, 2, 3]);
    body.extend_from_slice(PUBLIC);
    assert_eq!(load.serialize(), expected_command(0x157, &body));
    assert_eq!(load.payload_size(), body.len() + 10);
    let mut payload = PUBLIC.to_vec();
    payload.extend_from_slice(&[0, 3, 1, 2, 3, 0, 4, 9, 8, 7, 6]);
    for len in 0..payload.len() {
        assert!(ImportCmd::deserialize_no_wrapping_key(&payload[..len]).is_none());
    }
    payload.extend_from_slice(&[0; 7]);
    let decoded = ImportCmd::deserialize_no_wrapping_key(&payload).unwrap();
    assert_eq!(decoded.object_public.serialize(), PUBLIC);
    assert_eq!(decoded.duplicate.serialize(), [0, 3, 1, 2, 3]);
    assert_eq!(decoded.in_sym_seed.serialize(), [0, 4, 9, 8, 7, 6]);
    assert_eq!(decoded.encryption_key.serialize(), [0, 0]);
    assert_eq!(decoded.symmetric_alg.serialize(), [0, 16]);
}

fn reply(object: bool) -> Vec<u8> {
    let mut bytes = vec![0x80, 2, 0, 0, 0, 0, 0, 0, 0, 0];
    if object {
        bytes.extend_from_slice(&[0x80, 0x11, 0x22, 0x33]);
    }
    bytes.extend_from_slice(&[0, 0, 0, 5, 0, 3, 0xaa, 0xbb, 0xcc, 0, 0, 1, 0, 0]);
    let length = bytes.len() as u32;
    bytes[2..6].copy_from_slice(&length.to_be_bytes());
    bytes
}

// Test: Decode import/load/NV-read success and failure replies, truncate
//       post-header fields, and corrupt import/load parameter/header lengths.
// Expected: Private/name/data bytes, handles and auth flags survive; TPM failures
//       have empty results; inconsistent and incomplete replies are rejected.
#[test]
fn variable_replies_preserve_payloads_and_reject_inconsistent_lengths() {
    let import = reply(false);
    let decoded = ImportReply::deserialize(&import).unwrap();
    assert_eq!(decoded.out_private.serialize(), [0, 3, 0xaa, 0xbb, 0xcc]);
    assert_eq!(decoded.parameter_size.get(), 5);
    assert_eq!(decoded.auth.session, 1);
    assert!(
        decoded
            .base_validation(SessionTagEnum::Sessions.into())
            .unwrap()
    );
    let load = reply(true);
    let decoded = LoadReply::deserialize(&load).unwrap();
    assert_eq!(decoded.name.serialize(), [0, 3, 0xaa, 0xbb, 0xcc]);
    assert_eq!(0x80112233u32, decoded.object_handle);
    assert_eq!(decoded.parameter_size.get(), 5);
    assert_eq!(decoded.auth.session, 1);
    assert!(
        decoded
            .base_validation(SessionTagEnum::Sessions.into())
            .unwrap()
    );
    let decoded = NvReadReply::deserialize(&import).unwrap();
    assert_eq!(decoded.data.serialize(), [0, 3, 0xaa, 0xbb, 0xcc]);
    assert_eq!(decoded.parameter_size.get(), 5);
    assert_eq!(decoded.auth.session, 1);
    assert!(
        decoded
            .base_validation(SessionTagEnum::Sessions.into())
            .unwrap()
    );
    for len in 10..import.len() {
        assert!(ImportReply::deserialize(&import[..len]).is_none());
        assert!(NvReadReply::deserialize(&import[..len]).is_none());
    }
    for len in 10..load.len() {
        assert!(LoadReply::deserialize(&load[..len]).is_none());
    }
    for field in [5, 13] {
        let mut bad = import.clone();
        bad[field] += 1;
        assert!(ImportReply::deserialize(&bad).is_none());
    }
    for field in [5, 17] {
        let mut bad = load.clone();
        bad[field] += 1;
        assert!(LoadReply::deserialize(&bad).is_none());
    }
    let failure = [0x80, 1, 0, 0, 0, 10, 0, 0, 1, 1];
    let decoded = ImportReply::deserialize(&failure).unwrap();
    assert_eq!(decoded.out_private.size.get(), 0);
    assert!(
        !decoded
            .base_validation(SessionTagEnum::Sessions.into())
            .unwrap()
    );
    let decoded = LoadReply::deserialize(&failure).unwrap();
    assert_eq!(decoded.name.size.get(), 0);
    assert_eq!(0u32, decoded.object_handle);
    assert!(
        !decoded
            .base_validation(SessionTagEnum::Sessions.into())
            .unwrap()
    );
    let decoded = NvReadReply::deserialize(&failure).unwrap();
    assert_eq!(decoded.data.size.get(), 0);
    assert!(
        !decoded
            .base_validation(SessionTagEnum::Sessions.into())
            .unwrap()
    );
}

// Test: Grow an NV write, attempt an oversized update, then shrink to empty.
// Expected: Size, data and offset change together without stale bytes; invalid
//       updates report the typed bound error and leave valid commands unchanged.
#[test]
fn nv_write_updates_are_atomic_on_invalid_input() {
    let mut command = NvWriteCmd::new(
        SessionTagEnum::Sessions.into(),
        TPM20_RH_OWNER,
        auth(),
        0,
        0x01400002,
        &[1],
        0,
    )
    .unwrap();
    command
        .update_write_data(&[0xaa, 0xbb, 0xcc], 0x1234)
        .unwrap();
    let mut body = AUTH[..4].to_vec();
    body.extend_from_slice(&[1, 0x40, 0, 2]);
    body.extend_from_slice(&AUTH[4..]);
    body.extend_from_slice(&[0, 3, 0xaa, 0xbb, 0xcc, 0x12, 0x34]);
    assert_eq!(command.serialize(), expected_command(0x137, &body));
    assert_eq!(command.payload_size(), 10 + body.len());
    let previous = command.serialize();
    assert!(
        matches!(command.update_write_data(&[0;MAX_DIGEST_BUFFER_SIZE+1],0xffff),Err(TpmProtoError::NvWriteData(InvalidInput::BufferSizeTooLarge(size,MAX_DIGEST_BUFFER_SIZE))) if size==MAX_DIGEST_BUFFER_SIZE+1)
    );
    assert_eq!(command.serialize(), previous);
    for (data, offset) in [(&[0x5a][..], 0xffff), (&[][..], 0)] {
        command.update_write_data(data, offset).unwrap();
        let mut expected = AUTH[..4].to_vec();
        expected.extend_from_slice(&[1, 0x40, 0, 2]);
        expected.extend_from_slice(&AUTH[4..]);
        expected.extend_from_slice(&(data.len() as u16).to_be_bytes());
        expected.extend_from_slice(data);
        expected.extend_from_slice(&offset.to_be_bytes());
        assert_eq!(command.serialize(), expected_command(0x137, &expected));
        assert_eq!(command.payload_size(), 10 + expected.len());
    }
}

// Test: Build an RSA public area with a nonempty policy, decode every prefix,
//       and corrupt its size wrapper or independently exceed input capacities.
// Expected: Public fields retain their exact wire values, wrapper lengths must
//       match, and typed errors distinguish policy, unique and creation inputs.
#[test]
fn public_area_preserves_policy_and_checks_lengths_and_builder_errors() {
    let parameters = Tpm2bPublic::deserialize(PUBLIC)
        .unwrap()
        .public_area
        .parameters;
    let public = TpmtPublic::new(
        AlgIdEnum::RSA.into(),
        AlgIdEnum::SHA256.into(),
        TpmaObjectBits::from(0x00050472),
        &[0xa1, 0xb2],
        parameters,
        &[0xaa, 0xbb, 0xcc],
    )
    .unwrap();
    let wrapped = Tpm2bPublic::new(public);
    let mut expected = PUBLIC.to_vec();
    expected[1] = 27;
    expected.splice(10..12, [0, 2, 0xa1, 0xb2]);
    assert_eq!(wrapped.serialize(), expected);
    assert_eq!(wrapped.payload_size(), 29);
    assert_eq!(public.serialize(), expected[2..]);
    for len in 0..expected.len() {
        assert!(Tpm2bPublic::deserialize(&expected[..len]).is_none());
        if len >= 2 {
            assert!(TpmtPublic::deserialize(&expected[2..len]).is_none());
        }
    }
    assert_eq!(
        TpmtPublic::deserialize(&expected[2..]).unwrap().serialize(),
        expected[2..]
    );
    let parsed = Tpm2bPublic::deserialize(&expected).unwrap();
    assert_eq!(
        parsed.public_area.auth_policy.serialize(),
        [0, 2, 0xa1, 0xb2]
    );
    assert_eq!(parsed.serialize(), expected);
    expected.extend_from_slice(&[0xde, 0xad]);
    for size in [0u16, 26, 28, u16::MAX] {
        expected[..2].copy_from_slice(&size.to_be_bytes());
        assert!(Tpm2bPublic::deserialize(&expected).is_none());
    }
    let oversized = [0; MAX_DIGEST_BUFFER_SIZE + 1];
    for (policy, unique, is_policy) in [
        (&oversized[..], &[][..], true),
        (&[][..], &oversized[..], false),
    ] {
        let error = TpmtPublic::new(
            AlgIdEnum::RSA.into(),
            AlgIdEnum::SHA256.into(),
            TpmaObjectBits::new(),
            policy,
            parameters,
            unique,
        )
        .unwrap_err();
        match (is_policy, error) {
            (
                true,
                TpmProtoError::TpmtPublicAuthPolicy(InvalidInput::BufferSizeTooLarge(1025, 1024)),
            )
            | (
                false,
                TpmProtoError::TpmtPublicUnique(InvalidInput::BufferSizeTooLarge(1025, 1024)),
            ) => {}
            (_, error) => panic!("wrong input error: {error:?}"),
        }
    }
    assert!(matches!(
        CreatePrimaryCmd::new(
            SessionTagEnum::Sessions.into(),
            TPM20_RH_OWNER,
            auth(),
            &[],
            &[],
            public,
            &oversized,
            &[],
        ),
        Err(TpmProtoError::CreatePrimaryOutsideInfo(
            InvalidInput::BufferSizeTooLarge(1025, 1024)
        ))
    ));
    let selections = [PcrSelection {
        hash: AlgIdEnum::SHA256.into(),
        size_of_select: 3,
        bitmap: [0xff; 3],
    }; 6];
    assert!(matches!(
        CreatePrimaryCmd::new(
            SessionTagEnum::Sessions.into(),
            TPM20_RH_OWNER,
            auth(),
            &[],
            &[],
            public,
            &[],
            &selections,
        ),
        Err(TpmProtoError::CreatePrimaryCreationPcr(
            InvalidInput::PcrSelectionsLengthTooLong(6, 5)
        ))
    ));
}

// Test: Encode NV public metadata with nonempty policy and boundary data widths,
//       reject every truncated encoding, and exceed the policy input capacity.
// Expected: Index, attributes, policy and 16-bit data size keep their independent
//       wire values; incomplete data and an oversized policy are rejected.
#[test]
fn nv_public_preserves_metadata_and_rejects_incomplete_payloads() {
    for data_size in [0u16, 0x1234, u16::MAX] {
        let public = TpmsNvPublic::new(
            0x01c101d0,
            AlgIdEnum::SHA256.into(),
            crate::platform_akcert_attributes(),
            &[0xa1, 0xb2],
            data_size,
        )
        .unwrap();
        let mut expected = vec![1, 0xc1, 1, 0xd0, 0, 11, 0x42, 6, 0, 4, 0, 2, 0xa1, 0xb2];
        expected.extend_from_slice(&data_size.to_be_bytes());
        assert_eq!(public.serialize(), expected);
        assert_eq!(public.payload_size(), 16);
        let wrapped = Tpm2bNvPublic::new(public).unwrap();
        expected.splice(..0, [0, 16]);
        assert_eq!(wrapped.serialize(), expected);
        assert_eq!(wrapped.payload_size(), 18);
        for len in 0..expected.len() {
            assert!(Tpm2bNvPublic::deserialize(&expected[..len]).is_none());
        }
        let parsed = Tpm2bNvPublic::deserialize(&expected).unwrap();
        assert_eq!(parsed.nv_public.data_size.get(), data_size);
        assert_eq!(parsed.nv_public.attributes.as_bytes(), [0x42, 6, 0, 4]);
        assert_eq!(parsed.serialize(), expected);
    }
    assert!(matches!(
        TpmsNvPublic::new(
            0x01c101d0,
            AlgIdEnum::SHA256.into(),
            crate::platform_akcert_attributes(),
            &[0; MAX_DIGEST_BUFFER_SIZE + 1],
            4096,
        ),
        Err(TpmProtoError::TpmsNvPublicAuthPolicy(
            InvalidInput::BufferSizeTooLarge(1025, 1024)
        ))
    ));
}
