// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ReadPublic, Import/Load, NV-write, public area, and NV-public tests.

use super::command_tests::auth;
use super::command_tests::expected_command;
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

fn assert_variable_reply_success(import: &[u8], load: &[u8]) {
    let sess = SessionTagEnum::Sessions.into();
    let d = ImportReply::deserialize(import).unwrap();
    assert_eq!(d.out_private.serialize(), [0, 3, 0xaa, 0xbb, 0xcc]);
    assert_eq!((d.parameter_size.get(), d.auth.session), (5, 1));
    assert!(d.base_validation(sess).unwrap());
    let d = LoadReply::deserialize(load).unwrap();
    assert_eq!(d.name.serialize(), [0, 3, 0xaa, 0xbb, 0xcc]);
    assert_eq!(0x80112233u32, d.object_handle);
    assert_eq!((d.parameter_size.get(), d.auth.session), (5, 1));
    assert!(d.base_validation(sess).unwrap());
    let d = NvReadReply::deserialize(import).unwrap();
    assert_eq!(d.data.serialize(), [0, 3, 0xaa, 0xbb, 0xcc]);
    assert_eq!((d.parameter_size.get(), d.auth.session), (5, 1));
    assert!(d.base_validation(sess).unwrap());
}

fn assert_variable_reply_failures() {
    let sess = SessionTagEnum::Sessions.into();
    let failure = [0x80, 1, 0, 0, 0, 10, 0, 0, 1, 1];
    let d = ImportReply::deserialize(&failure).unwrap();
    assert_eq!(d.out_private.size.get(), 0);
    assert!(!d.base_validation(sess).unwrap());
    let d = LoadReply::deserialize(&failure).unwrap();
    assert_eq!(d.name.size.get(), 0);
    assert_eq!(0u32, d.object_handle);
    assert!(!d.base_validation(sess).unwrap());
    let d = NvReadReply::deserialize(&failure).unwrap();
    assert_eq!(d.data.size.get(), 0);
    assert!(!d.base_validation(sess).unwrap());
}

fn check_nv_write_update(command: &mut NvWriteCmd, data: &[u8], offset: u16) {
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

fn check_public_area_builder_errors(parameters: TpmsRsaParams, public: TpmtPublic) {
    let oversized = [0; MAX_DIGEST_BUFFER_SIZE + 1];
    let err = TpmtPublic::new(
        AlgIdEnum::RSA.into(),
        AlgIdEnum::SHA256.into(),
        TpmaObjectBits::new(),
        &oversized,
        parameters,
        &[],
    )
    .unwrap_err();
    assert!(matches!(
        err,
        TpmProtoError::TpmtPublicAuthPolicy(InvalidInput::BufferSizeTooLarge(1025, 1024))
    ));
    let err = TpmtPublic::new(
        AlgIdEnum::RSA.into(),
        AlgIdEnum::SHA256.into(),
        TpmaObjectBits::new(),
        &[],
        parameters,
        &oversized,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        TpmProtoError::TpmtPublicUnique(InvalidInput::BufferSizeTooLarge(1025, 1024))
    ));
    let sess = SessionTagEnum::Sessions.into();
    let outside = CreatePrimaryCmd::new(
        sess,
        TPM20_RH_OWNER,
        auth(),
        &[],
        &[],
        public,
        &oversized,
        &[],
    );
    assert!(matches!(
        outside,
        Err(TpmProtoError::CreatePrimaryOutsideInfo(
            InvalidInput::BufferSizeTooLarge(1025, 1024)
        ))
    ));
    let selections = [PcrSelection {
        hash: AlgIdEnum::SHA256.into(),
        size_of_select: 3,
        bitmap: [0xff; 3],
    }; 6];
    let pcr = CreatePrimaryCmd::new(
        sess,
        TPM20_RH_OWNER,
        auth(),
        &[],
        &[],
        public,
        &[],
        &selections,
    );
    assert!(matches!(
        pcr,
        Err(TpmProtoError::CreatePrimaryCreationPcr(
            InvalidInput::PcrSelectionsLengthTooLong(6, 5)
        ))
    ));
}

fn check_nv_public_size(data_size: u16) {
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

// IGNORED: Confirmed ReadPublicReply bounds defect; slices header before check.
// Test: Decode a ReadPublicReply shorter than its 10-byte fixed header.
// Expected: Truncated headers return None without panicking.
#[test]
#[ignore = "Confirmed product bug: ReadPublicReply slices the fixed header before checking input length"]
fn known_bug_short_read_public_reply_is_rejected_without_panicking() {
    let wire = read_public_success_reply();
    for len in 0..10 {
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

// Test: Decode every post-header prefix of a ReadPublic success reply.
// Expected: Incomplete public areas and names return None / TooSmall.
#[test]
fn read_public_rejects_truncated_post_header_prefixes() {
    let wire = read_public_success_reply();
    for len in 10..wire.len() {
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

fn assert_read_public_failure_reply() {
    let failure = [0x80, 1, 0, 0, 0, 10, 0, 0, 1, 0x8b];
    for session in [SessionTagEnum::NoSessions, SessionTagEnum::Sessions] {
        let (reply, ok) = ReadPublicCmd::base_validate_reply(&failure, session).unwrap();
        assert!(!ok);
        assert_eq!(reply.header.size.get(), 10);
        assert_eq!(reply.header.response_code.get(), 0x18b);
        assert_eq!(reply.out_public.size.get(), 0);
    }
}

// Test: Decode ReadPublic success and header-only failure replies.
// Expected: Public bytes and error codes survive; bad sizes and tags fail.
#[test]
fn read_public_success_and_failure_preserve_validation_contract() {
    let mut wire = read_public_success_reply();
    let (reply, ok) =
        ReadPublicCmd::base_validate_reply(&wire, SessionTagEnum::NoSessions).unwrap();
    assert!(ok && reply.header.size.get() == 46 && reply.header.response_code.get() == 0);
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
    let (reply, ok) =
        ReadPublicCmd::base_validate_reply(&wire, SessionTagEnum::NoSessions).unwrap();
    assert!(ok && reply.out_public.serialize() == PUBLIC);
    for size in [9u32, 45, 47, u32::MAX] {
        wire[2..6].copy_from_slice(&size.to_be_bytes());
        assert!(ReadPublicReply::deserialize(&wire).is_none());
    }
    assert_read_public_failure_reply();
}

// Test: Serialize Import and Load commands with RSA public, dup, and seed.
// Expected: Commands retain wire order, opcodes, auth, and buffer payloads.
#[test]
fn import_and_load_preserve_object_buffers_and_wire_order() {
    let public = Tpm2bPublic::deserialize(PUBLIC).unwrap();
    assert_eq!(public.serialize(), PUBLIC);
    let empty = Tpm2bBuffer::new(&[]).unwrap();
    let duplicate = Tpm2bBuffer::new(&[1, 2, 3]).unwrap();
    let seed = Tpm2bBuffer::new(&[9, 8, 7, 6]).unwrap();
    let sym = TpmtSymDefObject::new(AlgIdEnum::NULL.into(), None, None);
    let sess = SessionTagEnum::Sessions.into();
    let import = ImportCmd::new(
        sess,
        TPM20_RH_OWNER,
        auth(),
        &empty,
        &public,
        &duplicate,
        &seed,
        &sym,
    );
    let tail = &[0, 3, 1, 2, 3, 0, 4, 9, 8, 7, 6, 0, 16][..];
    let body = [AUTH, &[0, 0], PUBLIC, tail].concat();
    assert_eq!(import.serialize(), expected_command(0x156, &body));
    assert_eq!(import.payload_size(), body.len() + 10);
    let load = LoadCmd::new(sess, TPM20_RH_OWNER, auth(), &duplicate, &public);
    let load_body = [AUTH, &[0, 3, 1, 2, 3], PUBLIC].concat();
    assert_eq!(load.serialize(), expected_command(0x157, &load_body));
    assert_eq!(load.payload_size(), load_body.len() + 10);
}

// Test: Decode ImportCmd::deserialize_no_wrapping_key and every strict prefix.
// Expected: All buffers survive with empty key/NULL alg; truncations fail.
#[test]
fn import_no_wrapping_key_rejects_truncation_and_preserves_buffers() {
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

// Test: Decode Import/Load/NV-read success, failure, truncated, and bad sizes.
// Expected: Valid replies keep payloads; truncated or inconsistent sizes fail.
#[test]
fn variable_replies_preserve_payloads_and_reject_inconsistent_lengths() {
    let import = reply(false);
    let load = reply(true);
    assert_variable_reply_success(&import, &load);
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
    assert_variable_reply_failures();
}

// Test: Grow an NV write, attempt an oversized update, then shrink to empty.
// Expected: Valid updates serialize cleanly; oversized update leaves state.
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
    check_nv_write_update(&mut command, &[0xaa, 0xbb, 0xcc], 0x1234);
    let previous = command.serialize();
    let too_big = command.update_write_data(&[0; MAX_DIGEST_BUFFER_SIZE + 1], 0xffff);
    assert!(matches!(
        too_big,
        Err(TpmProtoError::NvWriteData(InvalidInput::BufferSizeTooLarge(
            size,
            MAX_DIGEST_BUFFER_SIZE
        ))) if size == MAX_DIGEST_BUFFER_SIZE + 1
    ));
    assert_eq!(command.serialize(), previous);
    check_nv_write_update(&mut command, &[0x5a], 0xffff);
    check_nv_write_update(&mut command, &[], 0);
}

fn assert_public_area_roundtrip_and_truncation(public: &TpmtPublic, expected: &[u8]) {
    let wrapped = Tpm2bPublic::new(*public);
    assert_eq!(wrapped.serialize(), expected);
    assert_eq!(wrapped.payload_size(), expected.len());
    assert_eq!(public.serialize(), &expected[2..]);
    for len in 0..expected.len() {
        assert!(Tpm2bPublic::deserialize(&expected[..len]).is_none());
        if len >= 2 {
            assert!(TpmtPublic::deserialize(&expected[2..len]).is_none());
        }
    }
    let inner = TpmtPublic::deserialize(&expected[2..]).unwrap();
    assert_eq!(inner.serialize(), &expected[2..]);
    let parsed = Tpm2bPublic::deserialize(expected).unwrap();
    assert_eq!(
        parsed.public_area.auth_policy.serialize(),
        [0, 2, 0xa1, 0xb2]
    );
}

// Test: Build an RSA public area with policy, check prefixes, sizes, errors.
// Expected: Exact wire values survive; bad sizes and oversized inputs fail.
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
    let mut expected = PUBLIC.to_vec();
    expected[1] = 27;
    expected.splice(10..12, [0, 2, 0xa1, 0xb2]);
    assert_public_area_roundtrip_and_truncation(&public, &expected);
    expected.extend_from_slice(&[0xde, 0xad]);
    for size in [0u16, 26, 28, u16::MAX] {
        expected[..2].copy_from_slice(&size.to_be_bytes());
        assert!(Tpm2bPublic::deserialize(&expected).is_none());
    }
    check_public_area_builder_errors(parameters, public);
}

// Test: Encode NV public metadata with policy and boundary data widths.
// Expected: Wire values survive; incomplete payloads and oversized policy fail.
#[test]
fn nv_public_preserves_metadata_and_rejects_incomplete_payloads() {
    for data_size in [0u16, 0x1234, u16::MAX] {
        check_nv_public_size(data_size);
    }
    let err = TpmsNvPublic::new(
        0x01c101d0,
        AlgIdEnum::SHA256.into(),
        crate::platform_akcert_attributes(),
        &[0; MAX_DIGEST_BUFFER_SIZE + 1],
        4096,
    );
    assert!(matches!(
        err,
        Err(TpmProtoError::TpmsNvPublicAuthPolicy(
            InvalidInput::BufferSizeTooLarge(1025, 1024)
        ))
    ));
}
