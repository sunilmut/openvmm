// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for ACPI MCFG serialization/parsing and owned SRAT/MCFG tables.

use super::*;
use crate::mcfg::*;

fn table(body: &[u8]) -> Vec<u8> {
    let mut raw = vec![0; 44];
    raw[..4].copy_from_slice(b"MCFG");
    raw[4..8].copy_from_slice(&(44u32 + body.len() as u32).to_le_bytes());
    raw.extend_from_slice(body);
    raw
}

// Test: Serialize and parse multiple encoded PCI segment/ECAM ranges.
// Expected: Segment order, address/bus values, and zero reserved bytes survive.
#[test]
fn mcfg_wire_ranges_serialize_and_parse() {
    assert_eq!(McfgHeader::new().as_bytes(), &[0; 8]);
    let range = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0x12, 0x34, 0, 0, 0, 0,
    ];
    assert_eq!(
        McfgSegmentBusRange::new(0x8877665544332211, 0xaa99, 0x12, 0x34).as_bytes(),
        range
    );
    let body = [&range[..], &range[..]].concat();
    let raw = table(&body);
    let mut found = Vec::new();
    let (header, fixed) = parse_mcfg(&raw, |range| found.push(range.as_bytes())).unwrap();
    assert_eq!(header.signature, *b"MCFG");
    assert_eq!(fixed.rsvd.get(), 0);
    assert_eq!(found, [&range[..], &range[..]]);
}

// Test: Parse MCFG tables across every header, length, signature, and body
//       truncation boundary.
// Expected: Each malformed input returns its exact ParseMcfgError variant
//       without invoking the range callback.
#[test]
fn mcfg_parser_rejects_malformed_headers_and_bodies() {
    let range = [0x11u8; 16];
    let raw = table(&range);
    for len in 0..36 {
        let e = parse_mcfg(&raw[..len], |_| panic!()).unwrap_err();
        assert!(matches!(e, ParseMcfgError::MissingAcpiHeader));
    }
    let mut bad_sig = table(&[]);
    bad_sig[0] = b'X';
    let e = parse_mcfg(&bad_sig, |_| {}).unwrap_err();
    assert!(matches!(e, ParseMcfgError::InvalidSignature(s) if s == *b"XCFG"));
    let mut bad_len = table(&[]);
    bad_len[4..8].copy_from_slice(&45u32.to_le_bytes());
    let e = parse_mcfg(&bad_len, |_| {}).unwrap_err();
    assert!(matches!(e, ParseMcfgError::MismatchedLength(45, 44)));
    for len in 36..44 {
        let mut short = raw[..len].to_vec();
        short[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        let e = parse_mcfg(&short, |_| {}).unwrap_err();
        assert!(matches!(e, ParseMcfgError::MissingFixedHeader));
    }
    for len in 1..16 {
        let e = parse_mcfg(&table(&range[..len]), |_| panic!()).unwrap_err();
        assert!(matches!(e, ParseMcfgError::BadSegmentBusRange));
    }
}

// Test: Convert borrowed SRAT to OwnedSrat and construct OwnedSrat directly,
//       then drop the raw input buffer.
// Expected: Both owned instances preserve headers and records; empty input
//       fails with MissingAcpiHeader.
#[test]
#[cfg(feature = "alloc")]
fn owned_srat_preserves_records_after_input_is_dropped() {
    let cpu = SratApic::new(7, 0x44332211);
    let memory = SratMemory::new(0x12345000, 0x56789000, 9);
    let raw = srat_table(&[cpu.as_bytes(), memory.as_bytes()].concat());
    let borrowed = BorrowedSrat::new(&raw).unwrap();
    assert_eq!(borrowed.apics[0].as_bytes(), cpu.as_bytes());
    assert_eq!(borrowed.memory[0].as_bytes(), memory.as_bytes());
    let converted = OwnedSrat::from(borrowed);
    let constructed = OwnedSrat::new(&raw).unwrap();
    drop(raw);
    for owned in [converted, constructed] {
        assert_eq!(owned.acpi_header.signature, *b"SRAT");
        assert_eq!(owned.srat_header.rsvd1.get(), 1);
        assert_eq!((owned.apics.len(), owned.memory.len()), (1, 1));
        assert_eq!(owned.apics[0].as_bytes(), cpu.as_bytes());
        assert_eq!(owned.memory[0].as_bytes(), memory.as_bytes());
    }
    assert!(matches!(
        OwnedSrat::new(&[]),
        Err(ParseSratError::MissingAcpiHeader)
    ));
}

// Test: Convert borrowed MCFG to OwnedMcfg and construct OwnedMcfg directly,
//       then drop the raw input buffer.
// Expected: Both owned instances preserve headers and ranges; empty input
//       fails with MissingAcpiHeader.
#[test]
#[cfg(feature = "alloc")]
fn owned_mcfg_preserves_records_after_input_is_dropped() {
    let range = McfgSegmentBusRange::new(0x12345678000, 4, 0x20, 0x3f);
    let raw = table(range.as_bytes());
    let borrowed = BorrowedMcfg::new(&raw).unwrap();
    assert_eq!(borrowed.segment_bus_ranges[0].as_bytes(), range.as_bytes());
    let converted = OwnedMcfg::from(borrowed);
    let constructed = OwnedMcfg::new(&raw).unwrap();
    drop(raw);
    for owned in [converted, constructed] {
        assert_eq!(owned.acpi_header.signature, *b"MCFG");
        assert_eq!(owned.mcfg_header.rsvd.get(), 0);
        assert_eq!(owned.segment_bus_ranges.len(), 1);
        assert_eq!(owned.segment_bus_ranges[0].as_bytes(), range.as_bytes());
    }
    assert!(matches!(
        OwnedMcfg::new(&[]),
        Err(ParseMcfgError::MissingAcpiHeader)
    ));
}
