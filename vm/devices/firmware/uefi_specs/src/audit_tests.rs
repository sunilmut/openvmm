// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::hyperv::common::EfiStatus64NoErrorBit;
use crate::uefi::common::{EfiStatus, EfiStatus64};
use crate::uefi::time::{EFI_TIME, EfiTimezone};
use std::format;
use test_with_tracing::test;
use zerocopy::{FromBytes, IntoBytes};

// Test: Diagnose full-width and legacy statuses read directly from wire bytes.
// Expected: Known errors retain their names; legacy warnings become errors,
//       and unknown full-width codes retain their numeric identity.
#[test]
fn status_debug_reports_decoded_wire_semantics() {
    for (wire, full, legacy) in [
        ([0; 8], "SUCCESS", "SUCCESS"),
        ([5, 0, 0, 0, 0, 0, 0, 0], "5", "BUFFER_TOO_SMALL"),
        (
            [5, 0, 0, 0, 0, 0, 0, 0x80],
            "BUFFER_TOO_SMALL",
            "BUFFER_TOO_SMALL",
        ),
        (
            [0x34, 0x12, 0, 0, 0, 0, 0, 0],
            "4660",
            "9223372036854780468",
        ),
        (
            [0, 0, 0, 0, 0, 0, 0, 0x80],
            "9223372036854775808",
            "9223372036854775808",
        ),
    ] {
        let full_status = EfiStatus64::read_from_bytes(&wire).unwrap();
        let legacy_status = EfiStatus64NoErrorBit::read_from_bytes(&wire).unwrap();
        assert_eq!(format!("{full_status:?}"), full);
        assert_eq!(format!("{legacy_status:?}"), legacy);
    }
}

// Test: Write UTC and unspecified-zone times into every too-small output budget.
// Expected: Display propagates the writer's error at date, fraction and suffix
//       boundaries; an exact budget emits the complete literal timestamp.
#[test]
fn time_display_propagates_output_errors() {
    use core::fmt::{self, Write};
    use std::string::String;

    struct BoundedWriter {
        text: String,
        remaining: usize,
    }

    impl Write for BoundedWriter {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            if text.len() > self.remaining {
                return Err(fmt::Error);
            }
            self.remaining -= text.len();
            self.text.push_str(text);
            Ok(())
        }
    }

    let mut time = EFI_TIME {
        year: 2026,
        month: 12,
        day: 1,
        hour: 13,
        minute: 8,
        second: 15,
        ..EFI_TIME::ZEROED
    };
    for (nanosecond, timezone, expected) in [
        (0, 0, "2026-12-01T13:08:15Z"),
        (999_999_999, 0, "2026-12-01T13:08:15.999999999Z"),
        (1, 2047, "2026-12-01T13:08:15.000000001"),
    ] {
        time.nanosecond = nanosecond;
        time.timezone = EfiTimezone(timezone);
        for budget in 0..=expected.len() {
            let mut writer = BoundedWriter {
                text: String::new(),
                remaining: budget,
            };
            let result = write!(writer, "{time}");
            if budget == expected.len() {
                assert_eq!(result, Ok(()));
                assert_eq!(writer.text, expected);
            } else {
                assert_eq!(result, Err(fmt::Error), "budget {budget}");
                assert!(expected.starts_with(&writer.text));
            }
        }
    }
}

// Test: Read a nonzero EFI_TIME and its Hyper-V status envelope from wire data.
// Expected: Calendar, nanoseconds, signed timezone, daylight and padding occupy
//       their specified slots; short and oversized fixed records are rejected.
#[test]
fn time_wire_layout_preserves_all_fields() {
    use crate::hyperv::time::VmEfiTime;

    let wire = [
        0x05, 0x80, 0, 0, 0, 0, 0, 0x80, // Unknown full-width status.
        0xea, 0x07, 12, 1, 13, 8, 15, 0xa5, 0xff, 0xc9, 0x9a, 0x3b, 0x2e, 0xff, 3, 0x5a,
    ];
    let value = VmEfiTime::read_from_bytes(&wire).unwrap();
    assert_eq!(EfiStatus::from(value.status).0, 0x8000_0000_0000_8005);
    // Copy the packed member before borrowing it.
    let time = value.time;
    assert_eq!((time.year, time.month, time.day), (2026, 12, 1));
    assert_eq!((time.hour, time.minute, time.second), (13, 8, 15));
    assert_eq!(time.nanosecond, 999_999_999);
    assert_eq!(time.timezone, EfiTimezone(-210));
    assert!(time.daylight.adjust_daylight());
    assert!(time.daylight.in_daylight());
    assert_eq!((time.pad1, time.pad2), (0xa5, 0x5a));
    assert_eq!(time.as_bytes(), &wire[8..]);
    assert_eq!(value.as_bytes(), wire);
    assert!(VmEfiTime::read_from_bytes(&wire[..23]).is_err());
    assert!(EFI_TIME::read_from_bytes(&wire[7..]).is_err());
}

// Test: Decode packed boot load options and a hard-drive device-path payload.
// Expected: Multibyte fields and GUID bytes follow the firmware wire layout,
//       including unknown partition tags and exact fixed-header lengths.
#[test]
fn boot_records_decode_literal_wire_layout() {
    use crate::uefi::boot::{EfiDevicePathProtocol, EfiHardDriveDevice, EfiLoadOption};

    let load = EfiLoadOption::read_from_bytes(&[1, 0, 0, 0, 46, 0]).unwrap();
    let attributes = load.attributes;
    let path_len = load.file_path_list_length;
    assert_eq!((attributes, path_len), (1, 46));
    assert_eq!(load.as_bytes(), [1, 0, 0, 0, 46, 0]);
    let node = EfiDevicePathProtocol::read_from_bytes(&[4, 1, 42, 0]).unwrap();
    assert_eq!(node.device_type.0, 4);
    assert_eq!(node.sub_type, 1);
    assert_eq!(node.length, [42, 0]);
    let wire = [
        2, 0, 0, 0, // Partition number.
        0, 8, 0, 0, 0, 0, 0, 0, // First LBA.
        0, 0, 1, 0, 0, 0, 0, 0, // LBA count.
        0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0xa5, 0x5a, // Unknown tags remain representable, not validated here.
    ];
    let drive = EfiHardDriveDevice::read_from_bytes(&wire).unwrap();
    let (number, start, size, signature) = (
        drive.partition_number,
        drive.partition_start,
        drive.partition_size,
        drive.partition_signature,
    );
    assert_eq!((number, start, size), (2, 2048, 65536));
    assert_eq!(
        signature,
        guid::guid!("12345678-9abc-def0-1122-334455667788")
    );
    assert_eq!(
        (drive.partition_format.0, drive.partition_type.0),
        (0xa5, 0x5a)
    );
    assert_eq!(drive.as_bytes(), wire);
    assert!(EfiHardDriveDevice::read_from_bytes(&wire[..37]).is_err());
    assert!(EfiLoadOption::read_from_bytes(&[0; 7]).is_err());
}

// Test: Decode Hyper-V variable and crypto request headers from literal bytes.
// Expected: Buffer addresses and lengths are separate descriptor fields only,
//       vendor bytes retain GUID ordering, and legacy status loss is explicit.
#[test]
fn hyperv_request_layout_keeps_buffer_metadata_distinct() {
    use crate::hyperv::crypto::CryptoCommandDescriptor;
    use crate::hyperv::nvram::{NvramCommandDescriptor, NvramVariableCommand};

    let header = [1, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0];
    let nvram = NvramCommandDescriptor::read_from_bytes(&header).unwrap();
    assert_eq!(nvram.command.0, 1);
    assert_eq!(EfiStatus::from(nvram.status), EfiStatus::BUFFER_TOO_SMALL);
    assert_eq!(nvram.as_bytes(), header);
    let crypto =
        CryptoCommandDescriptor::read_from_bytes(&[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0])
            .unwrap();
    assert_eq!(crypto.command.0, u32::MAX);
    assert_eq!(EfiStatus::from(crypto.status), EfiStatus::SUCCESS);
    let wire = [
        0x27, 0, 0, 0, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 6, 0, 0, 0, 0x61, 0xdf,
        0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0, 0xe0, 0x98, 3, 0x2b, 0x8c, 0x11, 0x22,
        0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xff, 0xff, 0xff, 0xff,
    ];
    let value = NvramVariableCommand::read_from_bytes(&wire).unwrap();
    assert_eq!(value.attributes, 0x27);
    assert_eq!(value.name_address.get(), 0x1122_3344_5566_7788);
    assert_eq!(value.name_bytes, 6);
    assert_eq!(
        value.vendor_guid,
        guid::guid!("8be4df61-93ca-11d2-aa0d-00e098032b8c")
    );
    assert_eq!(value.data_address.get(), 0x8877_6655_4433_2211);
    assert_eq!(value.data_bytes, u32::MAX);
    assert_eq!(value.as_bytes(), wire);
    assert!(NvramVariableCommand::read_from_bytes(&wire[..43]).is_err());
    assert!(NvramCommandDescriptor::read_from_bytes(&header[..11]).is_err());
}

// Test: Read the dummy variable authentication header as a certificate envelope.
// Expected: The zero timestamp and complete 24-byte PKCS7 GUID header match
//       independent wire bytes; no certificate payload is implied.
#[test]
fn authentication_header_has_complete_pkcs7_wire_identity() {
    use crate::uefi::nvram::EFI_VARIABLE_AUTHENTICATION_2;

    let wire = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 24, 0, 0, 0, 0, 2, 0xf1, 0x0e, 0x9d, 0xd2,
        0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7,
    ];
    assert_eq!(EFI_VARIABLE_AUTHENTICATION_2::DUMMY.as_bytes(), wire);
    let auth = EFI_VARIABLE_AUTHENTICATION_2::read_from_bytes(&wire).unwrap();
    assert_eq!(auth.timestamp, EFI_TIME::ZEROED);
    assert_eq!(auth.auth_info.header.length, 24);
    assert_eq!(auth.auth_info.header.revision, 0x200);
    assert_eq!(auth.auth_info.header.certificate_type, 0xef1);
    assert_eq!(
        auth.auth_info.cert_type,
        guid::guid!("4aafd29d-68df-49ee-8aa9-347d375665a7")
    );
    assert!(EFI_VARIABLE_AUTHENTICATION_2::read_from_bytes(&wire[..39]).is_err());
}

// Test: Decode firmware version and packed advanced-logger message fixtures.
// Expected: Version strings and logger metadata occupy their protocol offsets,
//       without interpreting descriptor offsets as actual memory accesses.
#[test]
fn firmware_and_logger_headers_decode_independent_fixtures() {
    use crate::hyperv::advanced_logger::AdvancedLoggerMessageEntryV2;
    use crate::hyperv::firmware_version::MsvmFirmwareVersionInfo;

    let mut version = [0; 80];
    version[..32].copy_from_slice(&[
        b'M', b'V', b'F', b'W', 1, 0, 80, 0, 3, 0, 0, 0, 2, 0, 7, 0, b'2', b'6', b'.', b'0', b'.',
        b'5', b'5', 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    version[32..72].copy_from_slice(b"0123456789abcdef0123456789abcdef01234567");
    let record = MsvmFirmwareVersionInfo::read_from_bytes(&version).unwrap();
    assert_eq!(record.signature, *b"MVFW");
    assert_eq!(record.struct_version, [1, 0]);
    assert_eq!(record.header_size, [80, 0]);
    assert_eq!(record.flags, [3, 0, 0, 0]);
    assert_eq!(record.interface_version_major, [2, 0]);
    assert_eq!(record.interface_version_minor, [7, 0]);
    assert_eq!(&record.base_version[..8], b"26.0.55\0");
    assert_eq!(
        &record.git_commit[..40],
        b"0123456789abcdef0123456789abcdef01234567"
    );
    assert_eq!(&record.git_commit[40..], &[0; 8]);
    assert!(MsvmFirmwareVersionInfo::read_from_bytes(&version[..79]).is_err());

    let wire = [
        b'A', b'L', b'M', b'2', 2, 1, 0x40, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1, 4, 0, 5, 0, 24, 0,
    ];
    let message = AdvancedLoggerMessageEntryV2::read_from_bytes(&wire).unwrap();
    let (signature, level, timestamp, phase, len, offset) = (
        message.signature,
        message.debug_level,
        message.time_stamp,
        message.phase,
        message.message_len,
        message.message_offset,
    );
    assert_eq!(signature.to_le_bytes(), *b"ALM2");
    assert_eq!((message.major_version, message.minor_version), (2, 1));
    assert_eq!(level, 0x40);
    assert_eq!(timestamp, 0x0102_0304_0506_0708);
    assert_eq!((phase, len, offset), (4, 5, 24));
    assert!(AdvancedLoggerMessageEntryV2::read_from_bytes(&wire[..23]).is_err());
}

// Test: Resolve every public variable-name helper to an independent vendor/name.
// Expected: All names use exact case, little-endian UCS-2 and one terminator;
//       shared vendors do not collapse distinct variable identities.
#[cfg(feature = "std")]
#[test]
fn variable_helpers_preserve_exact_vendor_and_ucs2_identity() {
    use crate::{hyperv, linux, uefi};

    for ((vendor, name), expected_vendor, expected_name) in [
        (
            uefi::nvram::vars::SECURE_BOOT(),
            "8be4df61-93ca-11d2-aa0d-00e098032b8c",
            "SecureBoot",
        ),
        (
            uefi::nvram::vars::SETUP_MODE(),
            "8be4df61-93ca-11d2-aa0d-00e098032b8c",
            "SetupMode",
        ),
        (
            uefi::nvram::vars::PK(),
            "8be4df61-93ca-11d2-aa0d-00e098032b8c",
            "PK",
        ),
        (
            uefi::nvram::vars::KEK(),
            "8be4df61-93ca-11d2-aa0d-00e098032b8c",
            "KEK",
        ),
        (
            uefi::nvram::vars::DBDEFAULT(),
            "8be4df61-93ca-11d2-aa0d-00e098032b8c",
            "dbDefault",
        ),
        (
            uefi::nvram::vars::DB(),
            "d719b2cb-3d3a-4596-a3bc-dad00e67656f",
            "db",
        ),
        (
            uefi::nvram::vars::DBX(),
            "d719b2cb-3d3a-4596-a3bc-dad00e67656f",
            "dbx",
        ),
        (
            hyperv::nvram::vars::SECURE_BOOT_ENABLE(),
            "f0a30bc7-af08-4556-99c4-001009c93a44",
            "SecureBootEnable",
        ),
        (
            hyperv::nvram::vars::CURRENT_POLICY(),
            "77fa9abd-0359-4d32-bd60-28f4e78f784b",
            "CurrentPolicy",
        ),
        (
            hyperv::nvram::vars::OS_LOADER_INDICATIONS(),
            "610b9e98-c6f6-47f8-8b47-2d2da0d52a91",
            "OsLoaderIndications",
        ),
        (
            hyperv::nvram::vars::OS_LOADER_INDICATIONS_SUPPORTED(),
            "610b9e98-c6f6-47f8-8b47-2d2da0d52a91",
            "OsLoaderIndicationsSupported",
        ),
        (
            linux::nvram::vars::MOK_LIST(),
            "605dab50-e046-4300-abb6-3dd810dd8b23",
            "MokList",
        ),
        (
            linux::nvram::vars::MOK_LISTX(),
            "605dab50-e046-4300-abb6-3dd810dd8b23",
            "MokListX",
        ),
    ] {
        assert_eq!(vendor, expected_vendor.parse::<guid::Guid>().unwrap());
        let expected: std::vec::Vec<u8> = expected_name
            .encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(name.as_bytes(), expected, "{expected_name}");
    }
}
