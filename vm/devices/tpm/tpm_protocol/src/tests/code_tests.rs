// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TPM command code, session tag, response code, hash, and attribute tests.

use crate::tpm20proto::*;
use test_with_tracing::test;
use zerocopy::IntoBytes;

const VALID_SESSION_TAGS: [u16; 18] = [
    0x8000, 0x8001, 0x8002, 0x8014, 0x8015, 0x8016, 0x8017, 0x8018, 0x8019, 0x801a, 0x801b, 0x801c,
    0x801d, 0x8021, 0x8022, 0x8023, 0x8024, 0x8029,
];

const VALID_RESPONSE_CODES: [u32; 26] = [
    0, 0x84, 0x85, 0x8b, 0x8e, 0x95, 0x9a, 0x9f, 0x101, 0x145, 0x14a, 0x155, 0x901, 0x902, 0x903,
    0x904, 0x905, 0x906, 0x908, 0x909, 0x90a, 0x920, 0x921, 0x922, 0x923, 0x97f,
];

// Test: Decode the TPM command-code range including reserved holes.
// Expected: Valid commands round-trip in big-endian; holes return None.
#[test]
fn command_codes_preserve_assigned_values_and_reject_reserved_holes() {
    for raw in 0..=0x200 {
        let expected =
            (0x11f..=0x198).contains(&raw) && ![0x123, 0x15a, 0x15f, 0x166, 0x175].contains(&raw);
        let parsed = CommandCodeEnum::from_u32(raw);
        assert_eq!(parsed.is_some(), expected, "code {raw:x}");
        if let Some(parsed) = parsed {
            assert_eq!(parsed as u32, raw);
            let wire = CommandCode::from(parsed);
            assert_eq!(raw, wire);
            assert_eq!(wire.as_bytes(), raw.to_be_bytes());
            assert_eq!(wire.into_enum(), Some(parsed));
        }
    }
    assert!(CommandCodeEnum::from_u32(u32::MAX).is_none());
}

// Test: Decode every 16-bit session tag and known response/hash codes.
// Expected: Assigned values round-trip cleanly; unknown codes return None.
#[test]
fn session_response_and_hash_code_tables_do_not_alias_values() {
    for raw in 0..=u16::MAX {
        let parsed = SessionTagEnum::from_u16(raw);
        assert_eq!(parsed.is_some(), VALID_SESSION_TAGS.contains(&raw));
        if let Some(parsed) = parsed {
            assert_eq!(parsed as u16, raw);
            let wire = SessionTag::from(parsed);
            assert_eq!(raw, wire);
            assert_eq!(wire.as_bytes(), raw.to_be_bytes());
        }
    }
    for raw in 0..=0xa00 {
        let expected = VALID_RESPONSE_CODES.contains(&raw).then_some(raw);
        assert_eq!(ResponseCode::from_u32(raw).map(|c| c as u32), expected);
    }
    assert!(ResponseCode::from_u32(u32::MAX).is_none());
    for raw in [4u16, 11, 12, 13, 18] {
        let wire = AlgId::from(AlgIdEnum::from_u16(raw).unwrap());
        assert_eq!(raw, wire);
        assert_eq!(wire.as_bytes(), raw.to_be_bytes());
    }
    assert!(AlgIdEnum::from_u16(u16::MAX).is_none());
}

// Test: Build provisioned AK and platform-created AK certificate attributes.
// Expected: Only required TPM bits are set for AK, certificate, and handles.
#[test]
fn provisioned_key_and_certificate_masks_match_required_bits() {
    assert_eq!(
        crate::expected_ak_attributes().as_bytes(),
        0x00050472u32.to_be_bytes()
    );
    assert_eq!(u32::from(crate::platform_akcert_attributes()), 0x42060004);
    let handle = ReservedHandle::new(TPM20_HT_PERSISTENT, 0x123456);
    assert_eq!(0x81123456u32, handle);
    assert_eq!(handle.as_bytes(), [0x81, 0x12, 0x34, 0x56]);
}
