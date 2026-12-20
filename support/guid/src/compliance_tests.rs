// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Additional unit tests for GUID parsing, formatting, bytes, and adapters.

use super::Guid;
use super::ParseError;

fn assert_guid_contract(fields: Guid, bytes: [u8; 16], text: &str, upper: &str) {
    assert_eq!(Guid::parse(text.as_bytes()).unwrap(), fields);
    assert_eq!(Guid::try_from(text.as_bytes()).unwrap(), fields);
    assert_eq!(text.parse::<Guid>().unwrap(), fields);
    assert_eq!(Guid::from_slice(&bytes), fields);
    assert_eq!(<[u8; 16]>::from(fields), bytes);
    assert_eq!(format!("{fields}"), text);
    assert_eq!(format!("{fields:x}"), text);
    assert_eq!(format!("{fields:X}"), upper);
    assert_eq!(format!("{fields:?}"), text);
}

const SAMPLE_GUID: Guid = Guid {
    data1: 0x0123_4567,
    data2: 0x89ab,
    data3: 0xcdef,
    data4: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
};

const MAX_GUID: Guid = Guid {
    data1: u32::MAX,
    data2: u16::MAX,
    data3: u16::MAX,
    data4: [0xff; 8],
};

// Test: Parse and format zero, maximum, and sparse mixed-endian GUID fields.
// Expected: Public constructors and formats preserve literal field boundaries,
//       leading zeros, and high bits without depending on a round trip.
#[test]
fn boundary_values_preserve_fields_bytes_and_padding() {
    const SPARSE: Guid = guid!("{00000001-0002-8000-0080-000000000001}",);
    let sparse_bytes = [1, 0, 0, 0, 2, 0, 0, 0x80, 0, 0x80, 0, 0, 0, 0, 0, 1];
    assert_guid_contract(
        Guid::ZERO,
        [0; 16],
        "00000000-0000-0000-0000-000000000000",
        "00000000-0000-0000-0000-000000000000",
    );
    assert_guid_contract(
        MAX_GUID,
        [0xff; 16],
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
    );
    assert_guid_contract(
        SPARSE,
        sparse_bytes,
        "00000001-0002-8000-0080-000000000001",
        "00000001-0002-8000-0080-000000000001",
    );
    assert_eq!(
        (SPARSE.data1, SPARSE.data2, SPARSE.data3, SPARSE.data4),
        (1, 2, 0x8000, [0, 0x80, 0, 0, 0, 0, 0, 1])
    );
}

// Test: Parse mixed-case GUID strings and convert to mixed-endian bytes.
// Expected: Literal fields and bytes agree, formatting preserves hex case,
//       and only the null GUID is zero.
#[test]
fn textual_identity_and_mixed_endian_bytes_agree() {
    let bytes = [
        0x67, 0x45, 0x23, 0x01, 0xab, 0x89, 0xef, 0xcd, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    for text in [
        "01234567-89ab-cdef-0123-456789abcdef",
        "{01234567-89AB-CDEF-0123-456789ABCDEF}",
        "01234567-89aB-cDeF-0123-456789AbCdEf",
    ] {
        assert_eq!(text.parse::<Guid>().unwrap(), SAMPLE_GUID);
    }
    assert_guid_contract(
        SAMPLE_GUID,
        bytes,
        "01234567-89ab-cdef-0123-456789abcdef",
        "01234567-89AB-CDEF-0123-456789ABCDEF",
    );
    assert_eq!(Guid::default(), Guid::ZERO);
    assert_eq!(<[u8; 16]>::from(Guid::ZERO), [0; 16]);
    assert!(Guid::ZERO.is_zero());
    assert!(!SAMPLE_GUID.is_zero());
}

// Test: Corrupt every digit, separator, and brace, and supply wrong lengths.
// Expected: Digits, structure, and lengths return distinct typed errors and
//       expected display messages without panicking.
#[test]
fn malformed_guid_inputs_return_precise_errors() {
    let valid = *b"01234567-89ab-cdef-0123-456789abcdef";
    for length in [0, 1, 35, 37, 39, 128] {
        let err = Guid::parse(&vec![b'0'; length]).unwrap_err();
        assert!(matches!(err, ParseError::Length));
    }
    for offset in 0..36 {
        let sep = [8, 13, 18, 23].contains(&offset);
        for invalid in [b'g', b'/', 0, 0xff] {
            let mut input = valid;
            input[offset] = invalid;
            let err = Guid::parse(&input).unwrap_err();
            let ok = matches!(
                (sep, err),
                (true, ParseError::Format) | (false, ParseError::Digit)
            );
            assert!(ok, "offset {offset}");
        }
    }
    for offset in [0, 37] {
        let mut input = *b"{01234567-89ab-cdef-0123-456789abcdef}";
        input[offset] = b' ';
        assert!(matches!(Guid::parse(&input), Err(ParseError::Format)));
    }
    assert_eq!(ParseError::Length.to_string(), "invalid GUID length");
    assert_eq!(ParseError::Format.to_string(), "invalid GUID format");
    assert_eq!(ParseError::Digit.to_string(), "invalid GUID digit");
}

// Test: Reject every non-hex byte at each braced digit position.
// Expected: Braces do not shift digit validation in parse or TryFrom.
#[test]
fn braced_digit_validation_rejects_every_non_hex_byte() {
    let valid = *b"{01234567-89ab-cdef-0123-456789abcdef}";
    for offset in (1..37).filter(|offset| ![9, 14, 19, 24].contains(offset)) {
        for invalid in (0..=u8::MAX).filter(|byte| !byte.is_ascii_hexdigit()) {
            let mut input = valid;
            input[offset] = invalid;
            assert!(
                matches!(Guid::parse(&input), Err(ParseError::Digit)),
                "offset {offset}, byte {invalid:#x}"
            );
            assert!(matches!(
                Guid::try_from(input.as_slice()),
                Err(ParseError::Digit)
            ));
        }
    }
}

// Test: Pass malformed text through FromStr and TryFrom adapters, then parse a
//       valid GUID string afterward.
// Expected: Adapters preserve length, format, and digit error categories.
#[test]
fn parsing_adapters_preserve_error_categories() {
    for text in ["", "01234567-89ab-cdef-0123-456789abcdef\n"] {
        assert!(matches!(text.parse::<Guid>(), Err(ParseError::Length)));
    }
    for text in [
        "[01234567-89ab-cdef-0123-456789abcdef]",
        "{01234567_89ab-cdef-0123-456789abcdef}",
    ] {
        assert!(matches!(text.parse::<Guid>(), Err(ParseError::Format)));
        assert!(matches!(
            Guid::try_from(text.as_bytes()),
            Err(ParseError::Format)
        ));
    }
    for text in [
        "G1234567-89ab-cdef-0123-456789abcdef",
        "{01234567-89ab-cdef-0123-456789abcde:}",
        "01234567-89ab-cdef-0123-456789abcdé",
    ] {
        assert!(matches!(text.parse::<Guid>(), Err(ParseError::Digit)));
    }
    assert_eq!(
        "01234567-89ab-cdef-0123-456789abcdef"
            .parse::<Guid>()
            .unwrap(),
        SAMPLE_GUID
    );
}

// Test: Generate random GUIDs with the optional random source enabled.
// Expected: Every result encodes UUID version 4 and the RFC variant in the
//       correct Windows-layout fields.
#[cfg(feature = "getrandom")]
#[test]
fn random_guids_have_version_four_and_rfc_variant() {
    for _ in 0..16 {
        let guid = Guid::new_random();
        assert_eq!(guid.data3 >> 12, 4);
        assert_eq!(guid.data4[0] >> 6, 2);
        let bytes = <[u8; 16]>::from(guid);
        assert_eq!(bytes[7] >> 4, 4);
        assert_eq!(bytes[8] >> 6, 2);
    }
}

#[cfg(feature = "mesh")]
const WIRE_GUID: Guid = Guid {
    data1: 0x1234,
    data2: 0x56,
    data3: 0x78,
    data4: [0x90, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67],
};

#[cfg(feature = "mesh")]
const WIRE_BYTES: [u8; 17] = [
    0x08, 0xb4, 0x24, 0x10, 0x56, 0x18, 0x78, 0x22, 0x08, 0x90, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45,
    0x67,
];

// Test: Encode and decode a GUID against specified protobuf wire bytes.
// Expected: Fields retain wire numbers, integer values, and byte order;
//       truncated fields and wrong-length arrays return descriptive errors.
#[cfg(feature = "mesh")]
#[test]
fn mesh_adapter_preserves_literal_wire_contract() {
    assert_eq!(mesh_protobuf::encode(WIRE_GUID), WIRE_BYTES);
    assert_eq!(
        mesh_protobuf::decode::<Guid>(&WIRE_BYTES).unwrap(),
        WIRE_GUID
    );
    let bad_cases: &[(&[u8], &str)] = &[
        (&[0x08, 0x80], "eof parsing a varint"),
        (&[0x22, 0x08, 0x90], "eof parsing a byte array"),
        (
            &[0x22, 0x07, 1, 2, 3, 4, 5, 6, 7],
            "wrong packed array length",
        ),
        (
            &[0x22, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9],
            "wrong packed array length",
        ),
    ];
    for &(malformed, expected) in bad_cases {
        let err = mesh_protobuf::decode::<Guid>(malformed).unwrap_err();
        let cause = std::error::Error::source(&err).unwrap().to_string();
        assert_eq!(cause, expected);
    }
}

// Test: Convert between Windows GUID adapters with distinct literal fields.
// Expected: Every adapter preserves numeric fields and all eight trailing bytes
//       without swapping the mixed-endian fields or relying on a round trip.
#[cfg(windows)]
#[test]
fn windows_adapters_preserve_literal_fields() {
    let guid = Guid {
        data1: 0x0123_4567,
        data2: 0x89ab,
        data3: 0xcdef,
        data4: [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe],
    };
    let sys: windows_sys::core::GUID = guid.into();
    assert_eq!(
        (sys.data1, sys.data2, sys.data3, sys.data4),
        (guid.data1, guid.data2, guid.data3, guid.data4)
    );
    let win: windows::core::GUID = guid.into();
    assert_eq!(
        (win.data1, win.data2, win.data3, win.data4),
        (guid.data1, guid.data2, guid.data3, guid.data4)
    );
    let etw: win_etw_provider::GUID = guid.into();
    assert_eq!(
        (etw.data1, etw.data2, etw.data3, etw.data4),
        (guid.data1, guid.data2, guid.data3, guid.data4)
    );
    assert_eq!(Guid::from(sys), guid);
    assert_eq!(Guid::from(win), guid);
}
