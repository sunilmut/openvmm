// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::DllResourceDescriptor;
use super::try_find_resource_from_dll;
use fs_err::File;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use test_with_tracing::test;

// PE32+ header signatures and constants.
const DOS_MAGIC_MZ: u16 = 0x5a4d;
const PE_SIGNATURE: u32 = 0x0000_4550;
const MACHINE_AMD64: u16 = 0x8664;
const PE32_PLUS_OPTIONAL_HDR_SIZE: u16 = 240;
const PE_DLL_CHARACTERISTICS: u16 = 0x2022;
const PE32_PLUS_MAGIC: u16 = 0x020b;
const NUM_DATA_DIRECTORIES: u32 = 16;
const SECTION_CNT_INITIALIZED_READ: u32 = 0x4000_0040;
const RSRC_DIR_IS_SUBDIR: u32 = 0x8000_0000;
const RSRC_NAME_IS_STRING: u32 = 0x8000_0000;
const LANG_EN_US: u32 = 0x0409;

// Layout offsets in the synthetic PE32+ fixture.
const FIXTURE_IMAGE_LEN: usize = 0x320;
const DOS_PE_OFFSET_FIELD: usize = 0x3c;
const PE_HEADER_OFF: usize = 0x80;
const COFF_MACHINE_OFF: usize = PE_HEADER_OFF + 0x04;
const COFF_SECTION_COUNT_OFF: usize = PE_HEADER_OFF + 0x06;
const COFF_OPT_HDR_SIZE_OFF: usize = PE_HEADER_OFF + 0x14;
const COFF_CHARACTERISTICS_OFF: usize = PE_HEADER_OFF + 0x16;
const OPT_HDR_OFF: usize = PE_HEADER_OFF + 0x18;
const OPT_HDR_NUM_RVA_OFF: usize = OPT_HDR_OFF + 108;
const OPT_HDR_RSRC_DIR_RVA_OFF: usize = OPT_HDR_OFF + 128;
const OPT_HDR_RSRC_DIR_SIZE_OFF: usize = OPT_HDR_OFF + 132;
const RSRC_SECTION_HDR_OFF: usize = 0x188;
const DATA_SECTION_HDR_OFF: usize = 0x1b0;
const RSRC_SECTION_RVA: u32 = 0x1000;
const RSRC_SECTION_SIZE: u32 = 0x120;
const RSRC_SECTION_FILE_OFF: u32 = 0x200;
const DATA_SECTION_RVA: u32 = 0x2000;
const UNMAPPED_RVA: u32 = 0x2000;

// Resource tree offsets inside the `.rsrc` section (file offset 0x200).
const TYPE_DIR_NAMED_COUNT_OFF: usize = 0x20c;
const TYPE_ENTRY_NAME_OFF: usize = 0x210;
const TYPE_ENTRY_DATA_OFF: usize = 0x214;
const ID_DIR_ID_COUNT_OFF: usize = 0x22e;
const ID_ENTRY_ID_OFF: usize = 0x230;
const ID_ENTRY_DATA_OFF: usize = 0x234;
const LANG_DIR_ID_COUNT_OFF: usize = 0x24e;
const LANG_ENTRY_ID_OFF: usize = 0x250;
const LANG_ENTRY_DATA_OFF: usize = 0x254;
const DATA_ENTRY_RVA_OFF: usize = 0x260;
const DATA_ENTRY_SIZE_OFF: usize = 0x264;
const TYPE_NAME_LEN_OFF: usize = 0x280;
const TYPE_NAME_CHARS_OFF: usize = 0x282;

const RESOURCE_TYPE_VMFW: &[u8; 4] = b"VMFW";
const RESOURCE_TYPE_BIOS: &[u8; 4] = b"BIOS";
const RESOURCE_ID_FIRMWARE: u32 = 13515;
const RESOURCE_ID_MISSING: u32 = 13516;
const PAYLOAD_RVA: u32 = 0x1100;
const PAYLOAD_FILE_OFFSET: u64 = 0x300;
const PAYLOAD_LEN: u32 = 0x20;

fn put16(image: &mut [u8], offset: usize, value: u16) {
    image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(image: &mut [u8], offset: usize, value: u32) {
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn build_pe_fixture() -> Vec<u8> {
    let mut image = vec![0; FIXTURE_IMAGE_LEN];
    for (offset, value) in [
        (0, DOS_MAGIC_MZ),
        (COFF_MACHINE_OFF, MACHINE_AMD64),
        (COFF_SECTION_COUNT_OFF, 1),
        (COFF_OPT_HDR_SIZE_OFF, PE32_PLUS_OPTIONAL_HDR_SIZE),
        (COFF_CHARACTERISTICS_OFF, PE_DLL_CHARACTERISTICS),
        (OPT_HDR_OFF, PE32_PLUS_MAGIC),
        (TYPE_DIR_NAMED_COUNT_OFF, 1),
        (ID_DIR_ID_COUNT_OFF, 1),
        (LANG_DIR_ID_COUNT_OFF, 1),
        (TYPE_NAME_LEN_OFF, RESOURCE_TYPE_VMFW.len() as u16),
    ] {
        put16(&mut image, offset, value);
    }
    for (offset, value) in [
        (DOS_PE_OFFSET_FIELD, PE_HEADER_OFF as u32),
        (PE_HEADER_OFF, PE_SIGNATURE),
        (OPT_HDR_NUM_RVA_OFF, NUM_DATA_DIRECTORIES),
        (OPT_HDR_RSRC_DIR_RVA_OFF, RSRC_SECTION_RVA),
        (OPT_HDR_RSRC_DIR_SIZE_OFF, RSRC_SECTION_SIZE),
        (RSRC_SECTION_HDR_OFF + 8, RSRC_SECTION_SIZE),
        (RSRC_SECTION_HDR_OFF + 12, RSRC_SECTION_RVA),
        (RSRC_SECTION_HDR_OFF + 16, RSRC_SECTION_SIZE),
        (RSRC_SECTION_HDR_OFF + 20, RSRC_SECTION_FILE_OFF),
        (RSRC_SECTION_HDR_OFF + 36, SECTION_CNT_INITIALIZED_READ),
        (TYPE_ENTRY_NAME_OFF, RSRC_NAME_IS_STRING | 0x80),
        (TYPE_ENTRY_DATA_OFF, RSRC_DIR_IS_SUBDIR | 0x20),
        (ID_ENTRY_ID_OFF, RESOURCE_ID_FIRMWARE),
        (ID_ENTRY_DATA_OFF, RSRC_DIR_IS_SUBDIR | 0x40),
        (LANG_ENTRY_ID_OFF, LANG_EN_US),
        (LANG_ENTRY_DATA_OFF, 0x60),
        (DATA_ENTRY_RVA_OFF, PAYLOAD_RVA),
        (DATA_ENTRY_SIZE_OFF, PAYLOAD_LEN),
    ] {
        put32(&mut image, offset, value);
    }
    image[RSRC_SECTION_HDR_OFF..RSRC_SECTION_HDR_OFF + 5].copy_from_slice(b".rsrc");
    for (i, byte) in RESOURCE_TYPE_VMFW.iter().enumerate() {
        put16(&mut image, TYPE_NAME_CHARS_OFF + i * 2, u16::from(*byte));
    }
    for (i, byte) in image[PAYLOAD_FILE_OFFSET as usize..].iter_mut().enumerate() {
        *byte = (i * 7) as u8;
    }
    image
}

fn build_pe_fixture_with_data_section(file_offset: u32, raw_size: u32) -> Vec<u8> {
    let mut bytes = build_pe_fixture();
    put16(&mut bytes, COFF_SECTION_COUNT_OFF, 2);
    bytes[DATA_SECTION_HDR_OFF..DATA_SECTION_HDR_OFF + 5].copy_from_slice(b".data");
    for (offset, value) in [
        (DATA_SECTION_HDR_OFF + 8, raw_size),
        (DATA_SECTION_HDR_OFF + 12, DATA_SECTION_RVA),
        (DATA_SECTION_HDR_OFF + 16, raw_size),
        (DATA_SECTION_HDR_OFF + 20, file_offset),
        (DATA_SECTION_HDR_OFF + 36, SECTION_CNT_INITIALIZED_READ),
        (DATA_ENTRY_RVA_OFF, DATA_SECTION_RVA),
    ] {
        put32(&mut bytes, offset, value);
    }
    bytes
}

fn parse(bytes: &[u8], descriptor: &DllResourceDescriptor) -> anyhow::Result<Option<(u64, usize)>> {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = directory.path().join("fixture.dll");
    std::fs::write(&path, bytes).unwrap();
    try_find_resource_from_dll(&File::open(path).unwrap(), descriptor)
}

fn parse_and_read_payload(
    bytes: &[u8],
    descriptor: &DllResourceDescriptor,
) -> ((u64, usize), Vec<u8>) {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = directory.path().join("payload.dll");
    std::fs::write(&path, bytes).unwrap();
    let mut file = File::open(path).unwrap();
    let (offset, len) = try_find_resource_from_dll(&file, descriptor)
        .unwrap()
        .unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut payload = vec![0; len];
    file.read_exact(&mut payload).unwrap();
    ((offset, len), payload)
}

// Test: Locate a named firmware resource using its numeric ID.
// Expected: The reported file span contains the exact payload bytes; mismatched
// type or ID returns an error.
#[test]
fn named_resource_returns_payload_file_span() {
    let bytes = build_pe_fixture();
    let descriptor = DllResourceDescriptor::new(RESOURCE_TYPE_VMFW, RESOURCE_ID_FIRMWARE);
    let (span, payload) = parse_and_read_payload(&bytes, &descriptor);
    assert_eq!(span, (PAYLOAD_FILE_OFFSET, PAYLOAD_LEN as usize));
    assert_eq!(payload, bytes[PAYLOAD_FILE_OFFSET as usize..]);
    assert!(
        parse(
            &bytes,
            &DllResourceDescriptor::new(RESOURCE_TYPE_BIOS, RESOURCE_ID_FIRMWARE)
        )
        .unwrap_err()
        .to_string()
        .contains("resource type")
    );
    assert!(
        parse(
            &bytes,
            &DllResourceDescriptor::new(RESOURCE_TYPE_VMFW, RESOURCE_ID_MISSING)
        )
        .unwrap_err()
        .to_string()
        .contains("id")
    );
}

// Test: Distinguish raw ROM blobs from recognized PE images with malformed
// resource trees.
// Expected: Raw or truncated headers return Ok(None); recognized PE images with
// absent resource directories or malformed entries return errors.
#[test]
fn raw_fallback_does_not_hide_resource_tree_errors() {
    let descriptor = DllResourceDescriptor::new(RESOURCE_TYPE_VMFW, RESOURCE_ID_FIRMWARE);
    for bytes in [&[][..], b"original raw ROM", b"MZ\0\0"] {
        assert_eq!(parse(bytes, &descriptor).unwrap(), None);
    }
    for (offset, value) in [
        (OPT_HDR_RSRC_DIR_RVA_OFF, 0),
        (TYPE_ENTRY_DATA_OFF, 0x60),
        (ID_ENTRY_DATA_OFF, 0x60),
        (LANG_ENTRY_DATA_OFF, RSRC_DIR_IS_SUBDIR | 0x60),
        (DATA_ENTRY_RVA_OFF, UNMAPPED_RVA),
    ] {
        let mut bytes = build_pe_fixture();
        put32(&mut bytes, offset, value);
        assert!(parse(&bytes, &descriptor).is_err(), "offset {offset:#x}");
    }
}

// Test: Supply zero or multiple language entries for a resource ID.
// Expected: Ambiguous or absent language selection returns an error rather than
// falling back to None or picking a language.
#[test]
fn language_selection_requires_exactly_one_entry() {
    let descriptor = DllResourceDescriptor::new(RESOURCE_TYPE_VMFW, RESOURCE_ID_FIRMWARE);
    for count in [0, 2] {
        let mut bytes = build_pe_fixture();
        put16(&mut bytes, LANG_DIR_ID_COUNT_OFF, count);
        assert!(
            parse(&bytes, &descriptor).is_err(),
            "language count {count}"
        );
    }
}

// Test: Read a resource ending at EOF and empty resources at or before EOF.
// Expected: Mapped spans preserve exact file offsets and sizes, and reading the
// returned span yields the expected bytes.
#[test]
fn zero_size_and_exact_eof_resources_remain_readable() {
    let descriptor = DllResourceDescriptor::new(RESOURCE_TYPE_VMFW, RESOURCE_ID_FIRMWARE);
    let eof_offset = FIXTURE_IMAGE_LEN as u32;
    for (mut bytes, size, expected_start) in [
        (build_pe_fixture(), 0, PAYLOAD_FILE_OFFSET),
        (build_pe_fixture(), PAYLOAD_LEN, PAYLOAD_FILE_OFFSET),
        (
            build_pe_fixture_with_data_section(eof_offset, 0x40),
            0,
            u64::from(eof_offset),
        ),
    ] {
        put32(&mut bytes, DATA_ENTRY_SIZE_OFF, size);
        let (span, payload) = parse_and_read_payload(&bytes, &descriptor);
        assert_eq!(span, (expected_start, size as usize));
        assert_eq!(
            payload,
            bytes[expected_start as usize..expected_start as usize + size as usize]
        );
    }
}

// Test: Locate a readable payload extending past its mapped section raw size.
// Expected: Section RVA mapping returns the starting offset and full resource
// length, allowing the overlay bytes through EOF to be read.
#[test]
fn readable_span_is_not_restricted_to_section_size() {
    let descriptor = DllResourceDescriptor::new(RESOURCE_TYPE_VMFW, RESOURCE_ID_FIRMWARE);
    let eof_offset = FIXTURE_IMAGE_LEN as u32;
    let mut bytes = build_pe_fixture_with_data_section(eof_offset, 0x10);
    let expected = b"0123456789abcdefFEDCBA9876543210";
    bytes.extend_from_slice(expected);
    put32(&mut bytes, DATA_ENTRY_SIZE_OFF, expected.len() as u32);
    let (span, payload) = parse_and_read_payload(&bytes, &descriptor);
    assert_eq!(span, (u64::from(eof_offset), expected.len()));
    assert_eq!(payload, expected);
}

// Test: Look up a missing resource type, a missing ID, and an unmappable RVA.
// Expected: Each lookup failure returns the corresponding diagnostic context.
#[test]
fn lookup_errors_report_missing_type_id_and_unmappable_rva() {
    let mut bytes = build_pe_fixture();
    for (descriptor, expected) in [
        (
            DllResourceDescriptor::new(RESOURCE_TYPE_BIOS, RESOURCE_ID_FIRMWARE),
            "no entry for resource type found",
        ),
        (
            DllResourceDescriptor::new(RESOURCE_TYPE_VMFW, RESOURCE_ID_MISSING),
            "no entry for id found",
        ),
    ] {
        assert_eq!(
            parse(&bytes, &descriptor).unwrap_err().to_string(),
            expected
        );
    }
    put32(&mut bytes, DATA_ENTRY_RVA_OFF, UNMAPPED_RVA);
    assert_eq!(
        parse(
            &bytes,
            &DllResourceDescriptor::new(RESOURCE_TYPE_VMFW, RESOURCE_ID_FIRMWARE)
        )
        .unwrap_err()
        .to_string(),
        "unable to map data offset"
    );
}
