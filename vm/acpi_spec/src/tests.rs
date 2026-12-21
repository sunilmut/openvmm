// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for ACPI specification table wire layouts and parsers.

use crate::srat::*;
use std::vec;
use std::vec::Vec;
use zerocopy::IntoBytes;

mod iort_tests;
mod mcfg_tests;
mod platform_tests;

fn srat_table(body: &[u8]) -> Vec<u8> {
    let mut raw = vec![0; 48];
    raw[..4].copy_from_slice(b"SRAT");
    raw[4..8].copy_from_slice(&(48u32 + body.len() as u32).to_le_bytes());
    raw[36] = 1;
    raw.extend_from_slice(body);
    raw
}

fn sample_apic_record() -> [u8; 16] {
    [
        0, 16, 0x11, 0xab, 1, 0, 0, 0, 0, 0x22, 0x33, 0x44, 0, 0, 0, 0,
    ]
}

fn sample_memory_record() -> [u8; 40] {
    let mut mem = [0; 40];
    mem[0] = 1;
    mem[1] = 40;
    mem[2] = 9;
    mem[8] = 0x80;
    mem[12] = 2;
    mem[16] = 0x40;
    mem[28] = 1;
    mem
}

// Test: Serialize SRAT header and CPU affinity constructors.
// Expected: ACPI field offsets, little-endian domains, enabled bits, and
//       reserved bytes match the specification ABI.
#[test]
fn srat_cpu_constructors_match_acpi_wire_layout() {
    assert_eq!(
        SratHeader::new().as_bytes(),
        &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        SratApic::new(0xab, 0x44332211).as_bytes(),
        sample_apic_record()
    );
    let x2 = SratX2Apic::new(0x88776655, 0x44332211);
    assert_eq!(
        x2.as_bytes(),
        &[
            2, 24, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 1, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ]
    );
    let gicc = SratGicc::new(0x88776655, 0x44332211);
    assert_eq!(
        gicc.as_bytes(),
        &[
            3, 18, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 1, 0, 0, 0, 0, 0, 0, 0,
        ]
    );
}

// Test: Serialize SRAT memory and PCI generic initiator constructors.
// Expected: Split 64-bit addresses, lengths, PCI BDF fields, and enabled bits
//       match the ACPI SRAT wire layout.
#[test]
fn srat_memory_and_initiator_constructors_match_acpi_wire_layout() {
    let memory = SratMemory::new(0x8877665544332211, 0x123456789, 0x44332211);
    let mut expected_mem = [0; 40];
    expected_mem[..8].copy_from_slice(&[1, 40, 0x11, 0x22, 0x33, 0x44, 0, 0]);
    expected_mem[8..16].copy_from_slice(&0x8877665544332211u64.to_le_bytes());
    expected_mem[16..24].copy_from_slice(&0x123456789u64.to_le_bytes());
    expected_mem[28] = 1;
    assert_eq!(memory.as_bytes(), expected_mem);

    let pci = SratGenericInitiator::new_pci(0x1234, 0x56, 0xff, 0xfd, 0x44332211);
    let mut expected_pci = [0; 32];
    expected_pci[..12]
        .copy_from_slice(&[5, 32, 0, 1, 0x11, 0x22, 0x33, 0x44, 0x34, 0x12, 0x56, 0xfd]);
    expected_pci[24] = 1;
    assert_eq!(pci.as_bytes(), expected_pci);
}

// Test: Parse an encoded mixed CPU/memory SRAT table.
// Expected: Callbacks observe the exact original records in order.
#[test]
fn srat_parser_preserves_mixed_cpu_and_memory_records() {
    let apic = sample_apic_record();
    let memory = sample_memory_record();
    let body = [&apic[..], &memory[..], &apic[..]].concat();
    let raw = srat_table(&body);
    let mut cpus = Vec::new();
    let mut memories = Vec::new();
    let (header, fixed) = parse_srat(
        &raw,
        |cpu| cpus.push(cpu.as_bytes()),
        |mem| memories.push(mem.as_bytes()),
    )
    .unwrap();
    assert_eq!(header.signature, *b"SRAT");
    assert_eq!(fixed.rsvd1.get(), 1);
    assert_eq!(cpus, [&apic[..], &apic[..]]);
    assert_eq!(memories, [&memory[..]]);
}

// Test: Parse SRAT tables with truncated ACPI/fixed headers, bad signatures,
//       and mismatched lengths.
// Expected: Each header error maps to its exact ParseSratError variant.
#[test]
fn srat_parser_rejects_malformed_headers() {
    let raw = srat_table(&[]);
    for len in 0..36 {
        let e = parse_srat(&raw[..len], |_| panic!(), |_| panic!()).unwrap_err();
        assert!(matches!(e, ParseSratError::MissingAcpiHeader));
    }
    let mut bad_sig = srat_table(&[]);
    bad_sig[0] = b'X';
    let e = parse_srat(&bad_sig, |_| {}, |_| {}).unwrap_err();
    assert!(matches!(e, ParseSratError::InvalidSignature(s) if s == *b"XRAT"));
    let mut bad_len = srat_table(&[]);
    bad_len[4..8].copy_from_slice(&49u32.to_le_bytes());
    let e = parse_srat(&bad_len, |_| {}, |_| {}).unwrap_err();
    assert!(matches!(
        e,
        ParseSratError::MismatchedLength {
            in_header: 49,
            actual: 48
        }
    ));
    for len in 36..48 {
        let mut short = raw[..len].to_vec();
        short[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        let e = parse_srat(&short, |_| {}, |_| {}).unwrap_err();
        assert!(matches!(e, ParseSratError::MissingFixedHeader));
    }
}

// Test: Parse SRAT tables with truncated APIC/memory bodies and unknown types.
// Expected: Truncated records return BadApic or BadMemory without invoking
//       callbacks; unknown types return UnknownType.
#[test]
fn srat_parser_rejects_truncated_and_unknown_records() {
    let apic = sample_apic_record();
    let memory = sample_memory_record();
    for len in 1..16 {
        let raw = srat_table(&apic[..len]);
        let err = parse_srat(&raw, |_| panic!(), |_| panic!()).unwrap_err();
        assert!(matches!(err, ParseSratError::BadApic));
    }
    for len in 1..40 {
        let raw = srat_table(&memory[..len]);
        let err = parse_srat(&raw, |_| panic!(), |_| panic!()).unwrap_err();
        assert!(matches!(err, ParseSratError::BadMemory));
    }
    assert!(matches!(
        parse_srat(&srat_table(&[0xfe]), |_| {}, |_| {}),
        Err(ParseSratError::UnknownType(0xfe))
    ));
}

// Test: Mutate only the declared length of otherwise valid SRAT CPU and memory
//       records, with a valid full-record control.
// Expected: Invalid declared lengths fail before invoking a callback.
// IGNORED: Confirmed SRAT declared-length product bug.
#[test]
#[ignore = "Confirmed product bug: SRAT parser accepts a zero declared APIC length and invokes its callback"]
fn known_bug_srat_parser_rejects_invalid_declared_record_lengths() {
    let apic = SratApic::new(0xab, 0x44332211);
    let memory = SratMemory::new(0x100000000, 0x200000, 7);
    for (record, cpu_count, mem_count) in [(apic.as_bytes(), 1, 0), (memory.as_bytes(), 0, 1)] {
        let (mut cpus, mut mems) = (0, 0);
        parse_srat(&srat_table(record), |_| cpus += 1, |_| mems += 1).unwrap();
        assert_eq!((cpus, mems), (cpu_count, mem_count));
        for declared in [0, 1, record.len() as u8 - 1, record.len() as u8 + 1] {
            let mut malformed = record.to_vec();
            malformed[1] = declared;
            let (mut cpus, mut mems) = (0, 0);
            let raw = srat_table(&malformed);
            let res = parse_srat(&raw, |_| cpus += 1, |_| mems += 1);
            assert!(res.is_err(), "accepted declared length {declared}");
            assert_eq!((cpus, mems), (0, 0));
        }
    }
}

// Test: Parse valid CPU and memory records followed by an unknown type and
//       another valid CPU record.
// Expected: Callbacks retain the accepted prefix and parsing stops with
//       UnknownType without visiting later records.
#[test]
fn srat_parser_stops_after_unknown_record_without_losing_accepted_prefix() {
    let apic = SratApic::new(0xab, 0x44332211);
    let memory = SratMemory::new(0x100000000, 0x200000, 7);
    let body = [apic.as_bytes(), memory.as_bytes(), &[0xfe], apic.as_bytes()].concat();
    let raw = srat_table(&body);
    let mut cpus = Vec::new();
    let mut memories = Vec::new();
    let result = parse_srat(
        &raw,
        |cpu| cpus.push(cpu.as_bytes()),
        |memory| memories.push(memory.as_bytes()),
    );
    assert!(matches!(result, Err(ParseSratError::UnknownType(0xfe))));
    assert_eq!(cpus, [apic.as_bytes()]);
    assert_eq!(memories, [memory.as_bytes()]);
}
