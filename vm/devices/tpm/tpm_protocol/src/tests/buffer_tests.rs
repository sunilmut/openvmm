// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::tpm20proto::*;
use test_with_tracing::test;
use zerocopy::FromBytes;

// Test: Round-trip empty, small and maximum-sized 2B payloads with trailing
//       input and every truncation.
// Expected: Only declared bytes are serialized, unused backing bytes are zero,
//       limits report precise lengths, and incomplete encodings are rejected.
#[test]
fn sized_buffers_preserve_exact_payloads_and_enforce_capacity() {
    for len in [0, 1, 7, MAX_DIGEST_BUFFER_SIZE] {
        let payload: Vec<u8> = (0..len)
            .map(|index| (index.wrapping_mul(37)) as u8)
            .collect();
        let buffer = Tpm2bBuffer::new(&payload).unwrap();
        assert_eq!(buffer.size.get() as usize, len);
        assert_eq!(&buffer.buffer[..len], payload);
        assert!(buffer.buffer[len..].iter().all(|byte| *byte == 0));
        let mut expected = (len as u16).to_be_bytes().to_vec();
        expected.extend_from_slice(&payload);
        assert_eq!(buffer.serialize(), expected);
        assert_eq!(buffer.payload_size(), len + 2);
        for end in 0..expected.len() {
            assert!(Tpm2bBuffer::deserialize(&expected[..end]).is_none());
        }
        expected.extend_from_slice(&[0xa5; 3]);
        let decoded = Tpm2bBuffer::deserialize(&expected).unwrap();
        assert_eq!(decoded.size.get() as usize, len);
        assert_eq!(&decoded.buffer[..len], payload);
        assert!(decoded.buffer[len..].iter().all(|byte| *byte == 0));
        assert_eq!(decoded.serialize(), expected[..len + 2]);
    }
    assert!(
        matches!(Tpm2bBuffer::new(&[0;MAX_DIGEST_BUFFER_SIZE+1]),Err(InvalidInput::BufferSizeTooLarge(size,MAX_DIGEST_BUFFER_SIZE)) if size==MAX_DIGEST_BUFFER_SIZE+1)
    );
    assert!(Tpm2bBuffer::deserialize(&[4, 1]).is_none());
}

// Test: Validate reply headers for successful/failed commands, minimum sizes
//       and session tags.
// Expected: TPM failures require no sessions, successes use the requested tag,
//       and typed size/tag errors retain the success classification.
#[test]
fn reply_headers_enforce_session_and_size_invariants() {
    for code in [0u32, 0x101, 0xdeadbeef] {
        let success = code == 0;
        let tag = if success { 0x8002u16 } else { 0x8001 };
        let minimum = if success { 19u32 } else { 10 };
        let mut header = common::ReplyHeader {
            session_tag: tag.into(),
            size: minimum.into(),
            response_code: code.into(),
        };
        assert_eq!(
            header
                .base_validation(SessionTagEnum::Sessions.into(), 19)
                .unwrap(),
            success
        );
        header.size = (minimum + 7).into();
        assert_eq!(
            header
                .base_validation(SessionTagEnum::Sessions.into(), 19)
                .unwrap(),
            success
        );
        header.size = (minimum - 1).into();
        assert!(
            matches!(header.base_validation(SessionTagEnum::Sessions.into(),19),Err(ResponseValidationError::HeaderResponseSizeMismatch { size,expected_size,command_succeeded }) if size==minimum-1 && expected_size==minimum as usize && command_succeeded==success)
        );
        header.size = minimum.into();
        header.session_tag = 0x8000.into();
        assert!(
            matches!(header.base_validation(SessionTagEnum::Sessions.into(),19),Err(ResponseValidationError::HeaderSessionTagMismatch {response_session_tag:0x8000,command_succeeded,..}) if command_succeeded==success)
        );
    }
    assert!(matches!(
        StartupCmd::base_validate_reply(&[], SessionTagEnum::NoSessions),
        Err(ResponseValidationError::ResponseSizeTooSmall)
    ));
    let reply = [0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0];
    let (decoded, success) =
        StartupCmd::base_validate_reply(&reply, SessionTagEnum::NoSessions).unwrap();
    assert!(success);
    assert_eq!(decoded.as_bytes(), reply);
}

// IGNORED: Confirmed NV-read bounds defect; outside the ReadPublicReply fix.
// Test: Decode an NV read response that is shorter than its fixed header.
// Expected: Truncated bytes return None rather than causing a bounds panic.
#[test]
#[ignore = "Confirmed product bug: NV-read reply slices the fixed header before checking input length"]
fn known_bug_short_nv_read_reply_is_rejected_without_panicking() {
    for len in 0..10 {
        assert!(NvReadReply::deserialize(&vec![0; len]).is_none());
    }
}

// IGNORED: Confirmed fixed session-reply size defect; not authorized here.
// Test: Decode a session command's complete success reply and legal header-only
//       TPM failure reply.
// Expected: Success validates with session data; failure preserves its code
//       without demanding success-only authorization bytes.
#[test]
#[ignore = "Confirmed product bug: typed session reply decoding rejects a legal header-only TPM failure as ResponseSizeTooSmall"]
fn known_bug_session_command_accepts_header_only_tpm_failure_reply() {
    let success = [0x80, 2, 0, 0, 0, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let (_, succeeded) =
        ClearControlCmd::base_validate_reply(&success, SessionTagEnum::Sessions).unwrap();
    assert!(succeeded);
    let failure = [0x80, 1, 0, 0, 0, 10, 0, 0, 1, 1];
    let (reply, succeeded) =
        ClearControlCmd::base_validate_reply(&failure, SessionTagEnum::Sessions).unwrap();
    assert!(!succeeded);
    let header = common::ReplyHeader::read_from_prefix(reply.as_bytes())
        .unwrap()
        .0;
    assert_eq!(header.response_code.get(), 0x101);
    assert_eq!(header.size.get(), 10);
}

// Test: Provide complete over-capacity TPM2B payloads with trailing input.
// Expected: Capacity rejection does not depend on truncation or accept data
//       beyond the limit.
#[test]
fn sized_buffer_rejects_complete_oversized_wire_payloads() {
    for size in [MAX_DIGEST_BUFFER_SIZE + 1, u16::MAX as usize] {
        let mut wire = (size as u16).to_be_bytes().to_vec();
        wire.extend(std::iter::repeat_n(0xa5, size));
        wire.extend_from_slice(&[0x81, 0, 0xff, 0x27]);
        assert!(Tpm2bBuffer::deserialize(&wire).is_none());
    }
}

// Test: Encode and decode RSA parameters with NULL or populated symmetric and
//       signing definitions, checking every incomplete field boundary.
// Expected: NULL definitions omit optional bytes, AES/RSASSA retain their
//       parameters, and nondefault key width/exponent use big-endian order.
#[test]
fn rsa_parameters_preserve_optional_fields_and_reject_truncation() {
    for (symmetric, symmetric_wire) in [
        (
            TpmtSymDefObject::new(
                AlgIdEnum::NULL.into(),
                Some(256),
                Some(AlgIdEnum::CFB.into()),
            ),
            vec![0, 16],
        ),
        (
            TpmtSymDefObject::new(
                AlgIdEnum::AES.into(),
                Some(256),
                Some(AlgIdEnum::CFB.into()),
            ),
            vec![0, 6, 1, 0, 0, 0x43],
        ),
    ] {
        assert_eq!(symmetric.serialize(), symmetric_wire);
        assert_eq!(symmetric.payload_size(), symmetric_wire.len());
        for len in 0..symmetric_wire.len() {
            assert!(TpmtSymDefObject::deserialize(&symmetric_wire[..len]).is_none());
        }
        assert_eq!(
            TpmtSymDefObject::deserialize(&symmetric_wire)
                .unwrap()
                .serialize(),
            symmetric_wire
        );
        for (scheme, scheme_wire) in [
            (
                TpmtRsaScheme::new(AlgIdEnum::NULL.into(), Some(AlgIdEnum::SHA512.into())),
                vec![0, 16],
            ),
            (
                TpmtRsaScheme::new(AlgIdEnum::RSASSA.into(), Some(AlgIdEnum::SHA256.into())),
                vec![0, 20, 0, 11],
            ),
        ] {
            assert_eq!(scheme.serialize(), scheme_wire);
            assert_eq!(scheme.payload_size(), scheme_wire.len());
            for len in 0..scheme_wire.len() {
                assert!(TpmtRsaScheme::deserialize(&scheme_wire[..len]).is_none());
            }
            assert_eq!(
                TpmtRsaScheme::deserialize(&scheme_wire)
                    .unwrap()
                    .serialize(),
                scheme_wire
            );
            let parameters = TpmsRsaParams::new(symmetric, scheme, 3072, 65537);
            let mut expected = symmetric_wire.clone();
            expected.extend_from_slice(&scheme_wire);
            expected.extend_from_slice(&[0x0c, 0, 0, 1, 0, 1]);
            assert_eq!(parameters.serialize(), expected);
            assert_eq!(parameters.payload_size(), expected.len());
            for len in 0..expected.len() {
                assert!(TpmsRsaParams::deserialize(&expected[..len]).is_none());
            }
            let parsed = TpmsRsaParams::deserialize(&expected).unwrap();
            assert_eq!(parsed.key_bits.get(), 3072);
            assert_eq!(parsed.exponent.get(), 65537);
            assert_eq!(parsed.serialize(), expected);
        }
    }
}

// Test: Build nonempty sensitive-create data and independently exceed each
//       input's capacity while leaving the other input valid.
// Expected: Nested size prefixes preserve both byte strings; typed errors
//       identify the offending input and its actual and permitted lengths.
#[test]
fn sensitive_create_preserves_payloads_and_identifies_invalid_inputs() {
    let sensitive = TpmsSensitiveCreate::new(&[0xa1, 0xb2], &[0xc3, 0xd4, 0xe5]).unwrap();
    assert_eq!(
        sensitive.serialize(),
        [0, 2, 0xa1, 0xb2, 0, 3, 0xc3, 0xd4, 0xe5]
    );
    assert_eq!(sensitive.payload_size(), 9);
    let wrapped = Tpm2bSensitiveCreate::new(sensitive);
    assert_eq!(
        wrapped.serialize(),
        [0, 9, 0, 2, 0xa1, 0xb2, 0, 3, 0xc3, 0xd4, 0xe5]
    );
    assert_eq!(wrapped.payload_size(), 11);
    let oversized = [0; MAX_DIGEST_BUFFER_SIZE + 1];
    assert!(matches!(
        TpmsSensitiveCreate::new(&oversized, &[]),
        Err(TpmProtoError::TpmsSensitiveCreateUserAuth(
            InvalidInput::BufferSizeTooLarge(1025, 1024)
        ))
    ));
    assert!(matches!(
        TpmsSensitiveCreate::new(&[], &oversized),
        Err(TpmProtoError::TpmsSensitiveCreateData(
            InvalidInput::BufferSizeTooLarge(1025, 1024)
        ))
    ));
}
