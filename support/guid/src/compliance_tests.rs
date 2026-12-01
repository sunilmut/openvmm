// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::Guid;
use super::ParseError;
use test_with_tracing::test;

// Test: Parse and format zero, maximum and sparse mixed-endian GUID fields.
// Expected: Public constructors and formats preserve literal field boundaries,
//       leading zeros and high bits without depending on a round trip.
#[test]
fn boundary_values_preserve_fields_bytes_and_padding() {
    const SPARSE: Guid = guid!("{00000001-0002-8000-0080-000000000001}",);
    for (fields, bytes, text, upper) in [
        (
            Guid::ZERO,
            [0; 16],
            "00000000-0000-0000-0000-000000000000",
            "00000000-0000-0000-0000-000000000000",
        ),
        (
            Guid {
                data1: u32::MAX,
                data2: u16::MAX,
                data3: u16::MAX,
                data4: [0xff; 8],
            },
            [0xff; 16],
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
        ),
        (
            Guid {
                data1: 1,
                data2: 2,
                data3: 0x8000,
                data4: [0, 0x80, 0, 0, 0, 0, 0, 1],
            },
            [1, 0, 0, 0, 2, 0, 0, 0x80, 0, 0x80, 0, 0, 0, 0, 0, 1],
            "00000001-0002-8000-0080-000000000001",
            "00000001-0002-8000-0080-000000000001",
        ),
    ] {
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
    assert_eq!(
        SPARSE,
        Guid {
            data1: 1,
            data2: 2,
            data3: 0x8000,
            data4: [0, 0x80, 0, 0, 0, 0, 0, 1],
        }
    );
}

// Test: Reject every non-hex byte at each braced digit and malformed text
//       through the public parsing adapters, including a valid parse afterward.
// Expected: Braces do not shift digit validation; adapters preserve the length,
//       format and digit error categories without retaining failed input.
#[test]
fn braced_digit_validation_and_parsing_adapters() {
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
        Guid {
            data1: 0x0123_4567,
            data2: 0x89ab,
            data3: 0xcdef,
            data4: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
        }
    );
}

// Test: Encode and decode a GUID against independently specified protobuf bytes.
// Expected: Fields retain their wire numbers, integer values and byte order;
//       truncated fields and arrays with the wrong length are rejected.
#[cfg(feature = "mesh")]
#[test]
fn mesh_adapter_preserves_literal_wire_contract() {
    let fields = Guid {
        data1: 0x1234,
        data2: 0x56,
        data3: 0x78,
        data4: [0x90, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67],
    };
    let wire = [
        0x08, 0xb4, 0x24, 0x10, 0x56, 0x18, 0x78, 0x22, 0x08, 0x90, 0xab, 0xcd, 0xef, 0x01, 0x23,
        0x45, 0x67,
    ];
    assert_eq!(mesh_protobuf::encode(fields), wire);
    assert_eq!(mesh_protobuf::decode::<Guid>(&wire).unwrap(), fields);
    for malformed in [
        &[0x08, 0x80][..],
        &[0x22, 0x08, 0x90][..],
        &[0x22, 0x07, 1, 2, 3, 4, 5, 6, 7][..],
        &[0x22, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9][..],
    ] {
        assert!(mesh_protobuf::decode::<Guid>(malformed).is_err());
    }
}

// Test: Inspect a GUID through its public diagnostics interface.
// Expected: The result is a single canonical lowercase string, not a directory
//       of implementation fields or a debug-only representation.
#[cfg(feature = "inspect")]
#[test]
fn inspect_adapter_exposes_canonical_string() {
    let guid = Guid {
        data1: 0x0123_abcd,
        data2: 0x0045,
        data3: 0x0067,
        data4: [0, 0x89, 0, 0xab, 0, 0xcd, 0, 0xef],
    };
    assert_eq!(
        inspect::inspect("", &guid).results(),
        inspect::Node::Value(inspect::Value::new("0123abcd-0045-0067-0089-00ab00cd00ef"))
    );
}

// Test: Convert between the Windows GUID adapters with distinct literal fields.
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
    assert_eq!(sys.data1, 0x0123_4567);
    assert_eq!(sys.data2, 0x89ab);
    assert_eq!(sys.data3, 0xcdef);
    assert_eq!(sys.data4, [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe]);
    let win: windows::core::GUID = guid.into();
    assert_eq!(win.data1, 0x0123_4567);
    assert_eq!(win.data2, 0x89ab);
    assert_eq!(win.data3, 0xcdef);
    assert_eq!(win.data4, [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe]);
    let etw: win_etw_provider::GUID = guid.into();
    assert_eq!(etw.data1, 0x0123_4567);
    assert_eq!(etw.data2, 0x89ab);
    assert_eq!(etw.data3, 0xcdef);
    assert_eq!(etw.data4, [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe]);
    assert_eq!(
        Guid::from(windows_sys::core::GUID {
            data1: 0x0123_4567,
            data2: 0x89ab,
            data3: 0xcdef,
            data4: [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe],
        }),
        guid
    );
    assert_eq!(
        Guid::from(windows::core::GUID {
            data1: 0x0123_4567,
            data2: 0x89ab,
            data3: 0xcdef,
            data4: [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe],
        }),
        guid
    );
}
