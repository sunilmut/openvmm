// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for UEFI BootOrder, device paths, and load-option parsing.

use super::END;
use super::OWNER;
use super::OWNER_BYTES;
use super::load_option;
use super::node;
use crate::boot_order::*;
use uefi_specs::uefi::boot;

const INVALID_NODE_LENGTHS: &[(u8, u8, usize)] = &[
    (1, 3, 19),
    (1, 4, 15),
    (3, 2, 3),
    (4, 1, 41),
    (4, 6, 15),
    (4, 7, 17),
    (2, 2, 14),
];

fn extract_unknown<'a>(path: EfiDevicePathProtocol<'a>) -> (u8, u8, &'a [u8]) {
    match path {
        EfiDevicePathProtocol::Hardware(HardwareDevice::Unknown {
            device_subtype,
            path_data,
        }) => (1, device_subtype.0, path_data),
        EfiDevicePathProtocol::Acpi(AcpiDevice::Unknown {
            device_subtype,
            path_data,
        }) => (2, device_subtype.0, path_data),
        EfiDevicePathProtocol::Messaging(MessagingDevice::Unknown {
            device_subtype,
            path_data,
        }) => (3, device_subtype.0, path_data),
        EfiDevicePathProtocol::Media(MediaDevice::Unknown {
            device_subtype,
            path_data,
        }) => (4, device_subtype.0, path_data),
        EfiDevicePathProtocol::End(EndDevice::Unknown {
            device_subtype,
            path_data,
        }) => (0x7f, device_subtype.0, path_data),
        EfiDevicePathProtocol::Unknown {
            device_type,
            device_subtype,
            path_data,
        } => (device_type.0, device_subtype, path_data),
        _ => panic!("expected unknown path"),
    }
}

// Test: Decode empty and nonempty boot orders with high-byte IDs/duplicates.
// Expected: Little-endian order survives and odd-length buffers fail.
#[test]
fn boot_order_preserves_ids_and_rejects_partial_entries() {
    assert_eq!(parse_boot_order(&[]).unwrap().collect::<Vec<_>>(), []);
    let bytes = [0x34, 0x12, 0xff, 0xff, 0, 0, 0x34, 0x12];
    assert_eq!(
        parse_boot_order(&bytes).unwrap().collect::<Vec<_>>(),
        [0x1234, 0xffff, 0, 0x1234]
    );
    for length in (1..bytes.len()).step_by(2) {
        assert!(matches!(
            parse_boot_order(&bytes[..length]),
            Err(Error::InvalidLength)
        ));
    }
}

// Test: Decode memory-mapped and SCSI device paths from raw wire bytes.
// Expected: Numeric fields retain their specified little-endian values.
#[test]
fn memory_and_scsi_device_nodes_preserve_fields() {
    let mem = [
        &7u32.to_le_bytes()[..],
        &0x1122334455667788u64.to_le_bytes(),
        &0x99aabbccddeeff00u64.to_le_bytes(),
    ]
    .concat();
    let bytes = node(1, 3, &mem);
    let (path, rest) = EfiDevicePathProtocol::parse(&bytes).unwrap();
    let expected_mem = boot::EfiMemoryMappedDevice {
        memory_type: boot::EfiMemoryType(7),
        start_address: 0x1122334455667788,
        end_address: 0x99aabbccddeeff00,
    };
    assert!(rest.is_empty());
    assert!(matches!(
        path,
        EfiDevicePathProtocol::Hardware(HardwareDevice::MemoryMapped(d)) if d == expected_mem
    ));
    let bytes = node(3, 2, &[0x34, 0x12, 0x78, 0x56]);
    let (path, _) = EfiDevicePathProtocol::parse(&bytes).unwrap();
    assert!(matches!(
        path,
        EfiDevicePathProtocol::Messaging(MessagingDevice::Scsi(d))
            if d == boot::EfiScsiDevice { target_id: 0x1234, logical_unit_num: 0x5678 }
    ));
}

// Test: Decode hard-drive media device paths from raw wire bytes.
// Expected: Partition bounds, GUID signature, format, and type round-trip.
#[test]
fn hard_drive_device_node_preserves_fields() {
    let mut drive = 3u32.to_le_bytes().to_vec();
    drive.extend(0x123456789u64.to_le_bytes());
    drive.extend(0x987654321u64.to_le_bytes());
    drive.extend(OWNER_BYTES);
    drive.extend([2, 2]);
    let bytes = node(4, 1, &drive);
    let (path, rest) = EfiDevicePathProtocol::parse(&bytes).unwrap();
    assert!(rest.is_empty());
    let EfiDevicePathProtocol::Media(MediaDevice::HardDrive(device)) = path else {
        panic!("expected hard-drive path");
    };
    assert_eq!(
        device,
        boot::EfiHardDriveDevice {
            partition_number: 3,
            partition_start: 0x123456789,
            partition_size: 0x987654321,
            partition_signature: OWNER,
            partition_format: boot::EfiPartitionFormat(2),
            partition_type: boot::EfiSignatureType(2),
        }
    );
}

// Test: Decode vendor and firmware GUID nodes with a distinct byte pattern.
// Expected: GUIDs survive; vendor payload and trailing nodes stay separate.
#[test]
fn guid_nodes_preserve_identity_and_payload_boundaries() {
    for (kind, subtype) in [(1, 4), (4, 6), (4, 7)] {
        let mut payload = OWNER_BYTES.to_vec();
        if kind == 1 {
            payload.extend([9, 8, 7]);
        }
        let mut bytes = node(kind, subtype, &payload);
        bytes.extend(END);
        let (path, rest) = EfiDevicePathProtocol::parse(&bytes).unwrap();
        assert_eq!(rest, END);
        let guid = match path {
            EfiDevicePathProtocol::Hardware(HardwareDevice::Vendor { vendor_guid, data }) => {
                assert_eq!(data, [9, 8, 7]);
                vendor_guid
            }
            EfiDevicePathProtocol::Media(MediaDevice::PiwgFirmwareFile(g)) if subtype == 6 => g,
            EfiDevicePathProtocol::Media(MediaDevice::PiwgFirmwareVolume(g)) if subtype == 7 => g,
            _ => panic!("incorrect GUID path variant"),
        };
        assert_eq!(guid, OWNER);
    }
}

// Test: Decode an expanded ACPI path with three NUL-terminated strings.
// Expected: Numeric IDs, all strings, and the trailing node remain distinct.
#[test]
fn expanded_acpi_preserves_all_identifiers() {
    let mut payload = 0x11223344u32.to_le_bytes().to_vec();
    payload.extend(0x55667788u32.to_le_bytes());
    payload.extend(0x99aabbccu32.to_le_bytes());
    payload.extend(b"PNP0A03\0UID-1\0COMPAT\0");
    let mut bytes = node(2, 2, &payload);
    bytes.extend(END);
    let (path, rest) = EfiDevicePathProtocol::parse(&bytes).unwrap();
    let EfiDevicePathProtocol::Acpi(AcpiDevice::ExpandedAcpi {
        numeric,
        hidstr,
        uidstr,
        cidstr,
    }) = path
    else {
        panic!("expected expanded ACPI path");
    };
    let expected = boot::EfiExpandedAcpiDevice {
        hid: 0x11223344,
        cid: 0x55667788,
        uid: 0x99aabbcc,
    };
    assert_eq!((numeric, rest), (expected, END));
    assert_eq!(
        (hidstr.to_bytes(), uidstr.to_bytes(), cidstr.to_bytes()),
        (&b"PNP0A03"[..], &b"UID-1"[..], &b"COMPAT"[..])
    );
}

// Test: Decode unknown node types/subtypes in each supported device family.
// Expected: Type, subtype, and opaque payload survive without consuming next.
#[test]
fn unknown_device_paths_remain_opaque() {
    for kind in [1, 2, 3, 4, 0x7f, 0x7e] {
        let mut bytes = node(kind, 0xfe, &[9, 8, 7]);
        bytes.extend(END);
        let (path, rest) = EfiDevicePathProtocol::parse(&bytes).unwrap();
        assert_eq!(extract_unknown(path), (kind, 0xfe, &[9, 8, 7][..]));
        assert_eq!(rest, END);
    }
}

// Test: Parse file-path nodes, missing UCS-2 terminators, and trailing bytes.
// Expected: Valid names keep UCS-2 bytes; malformed names return typed errors.
#[test]
fn file_device_paths_validate_name_boundaries() {
    let name = b"\\\0E\0F\0I\0\\\0b\0o\0o\0t\0.\0e\0f\0i\0\0\0";
    let bytes = node(4, 4, name);
    let (path, rest) = EfiDevicePathProtocol::parse(&bytes).unwrap();
    let EfiDevicePathProtocol::Media(MediaDevice::File(file)) = path else {
        panic!("expected file path");
    };
    assert_eq!((file.as_bytes(), rest.is_empty()), (name.as_slice(), true));
    for bad in [&b"A\0"[..], &b"A"[..]] {
        assert!(matches!(
            EfiDevicePathProtocol::parse(&node(4, 4, bad)),
            Err(Error::InvalidUcs2(_))
        ));
    }
    assert!(matches!(
        EfiDevicePathProtocol::parse(&node(4, 4, b"A\0\0\0B\0")),
        Err(Error::InvalidLength)
    ));
}

// Test: Supply truncated headers and inconsistent fixed-size device payloads.
// Expected: Every invalid length returns InvalidLength cleanly.
#[test]
fn malformed_device_lengths_are_rejected() {
    for length in 0..4 {
        assert!(matches!(
            EfiDevicePathProtocol::parse(&END[..length]),
            Err(Error::InvalidLength)
        ));
        assert!(matches!(
            EfiDevicePathProtocol::parse(&[1, 3, length as u8, 0]),
            Err(Error::InvalidLength)
        ));
    }
    assert!(matches!(
        EfiDevicePathProtocol::parse(&[1, 3, 0xff, 0xff]),
        Err(Error::InvalidLength)
    ));
    for &(kind, subtype, size) in INVALID_NODE_LENGTHS {
        assert!(matches!(
            EfiDevicePathProtocol::parse(&node(kind, subtype, &vec![0; size])),
            Err(Error::InvalidLength)
        ));
    }
}

// Test: Give expanded ACPI paths an unterminated string or trailing bytes.
// Expected: Missing terminators and trailing bytes yield distinct errors.
#[test]
fn malformed_acpi_strings_are_rejected() {
    let mut payload = vec![0; 12];
    payload.extend(b"HID\0UID\0CID");
    assert!(matches!(
        EfiDevicePathProtocol::parse(&node(2, 2, &payload)),
        Err(Error::NullTerminated(_))
    ));
    let mut payload = vec![0; 12];
    payload.extend(b"H\0U\0C\0trailing");
    assert!(matches!(
        EfiDevicePathProtocol::parse(&node(2, 2, &payload)),
        Err(Error::InvalidLength)
    ));
}

// Test: Parse a multi-instance boot path followed by binary optional data.
// Expected: Instance markers skip, END stops parsing, and optional bytes
//       are returned verbatim without being parsed as device nodes.
#[test]
fn load_option_preserves_instances_and_optional_data() {
    let paths = [
        node(3, 2, &[1, 0, 2, 0]),
        node(0x7f, 1, &[]),
        node(3, 2, &[3, 0, 4, 0]),
        END.to_vec(),
    ]
    .concat();
    let bytes = load_option(&paths, &[0xff, 0, 0x7f, 0xff]);
    let opt = EfiLoadOption::parse(&bytes).unwrap();
    assert_eq!((opt.attributes, opt.device_paths.len()), (0x11223344, 2));
    for (path, tid, lun) in [(&opt.device_paths[0], 1, 2), (&opt.device_paths[1], 3, 4)] {
        let exp = boot::EfiScsiDevice {
            target_id: tid,
            logical_unit_num: lun,
        };
        assert!(matches!(
            path,
            EfiDevicePathProtocol::Messaging(MessagingDevice::Scsi(d)) if *d == exp
        ));
    }
    assert_eq!(opt.opt, Some(&[0xff, 0, 0x7f, 0xff][..]));
    let empty = load_option(END, &[]);
    assert!(EfiLoadOption::parse(&empty).unwrap().opt.is_none());
}

// Test: Supply truncated headers, missing descriptions, and bad end markers.
// Expected: Structural, UCS-2, and path-end failures retain typed errors.
#[test]
fn malformed_load_options_are_rejected() {
    for length in 0..6 {
        assert!(matches!(
            EfiLoadOption::parse(&[0; 6][..length]),
            Err(Error::InvalidLength)
        ));
    }
    assert!(matches!(
        EfiLoadOption::parse(&[0; 6]),
        Err(Error::InvalidUcs2(_))
    ));
    assert!(matches!(
        EfiLoadOption::parse(&load_option(&[], &[])),
        Err(Error::DevicePathEnd)
    ));
    assert!(matches!(
        EfiLoadOption::parse(&load_option(&node(0x7f, 0xfe, &[]), &[])),
        Err(Error::DevicePathEnd)
    ));
}

// IGNORED: The parser never bounds device paths by file_path_list_length; it
//       accepts an end node completed by bytes outside the declared list.
//
// Test: Declare a device-path list shorter than its end-node header.
// Expected: Optional bytes outside the declared list cannot finish the path.
#[test]
#[ignore = "product bug: load options ignore their declared device-path-list length"]
fn load_option_respects_declared_device_path_length() {
    let mut bytes = load_option(END, &[]);
    bytes[4..6].copy_from_slice(&2u16.to_le_bytes());
    assert!(EfiLoadOption::parse(&bytes).is_err());
}
