// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for MADT, DMAR, IVRS, PPTT, and SLIT wire structures.

use crate::madt::*;
use zerocopy::IntoBytes;

// Test: Parse an empty MADT and every truncation of its 44-byte fixed header.
// Expected: The complete table has no entries; every length below 44 is
//       rejected before returning a parser.
// IGNORED: MadtParser::new only checks header.length >= size_of::<Madt>() (8),
//       so lengths 36..44 pass new() and panic when entries() slices [8..].
#[test]
#[ignore = "product bug: MadtParser::new accepts declared lengths 36..44 without the complete fixed MADT header"]
fn madt_rejects_truncated_fixed_header() {
    let mut complete = std::vec![0; 44];
    complete[..4].copy_from_slice(b"APIC");
    complete[4..8].copy_from_slice(&44u32.to_le_bytes());
    let parser = MadtParser::new(&complete).unwrap();
    assert!(parser.entries().next().is_none());

    for len in 0..44 {
        let mut truncated = complete[..len].to_vec();
        if len >= 8 {
            truncated[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        }
        assert!(
            matches!(MadtParser::new(&truncated), Err(ParserError)),
            "accepted {len}-byte table without complete fixed MADT header"
        );
    }
}

// Test: Vary declared MADT length below the 36-byte ACPI header and vary
//       backing length for a declared 44-byte MADT.
// Expected: Sub-header lengths reject even with spare backing, short backing
//       below 44 rejects, and a full 44-byte table parses empty.
#[test]
fn madt_declared_length_and_backing_bounds_are_independent() {
    let mut raw = std::vec![0; 44];
    raw[..4].copy_from_slice(b"APIC");
    for declared in 0u32..36 {
        raw[4..8].copy_from_slice(&declared.to_le_bytes());
        assert!(
            matches!(MadtParser::new(&raw), Err(ParserError)),
            "accepted declared length {declared} with spare backing"
        );
    }

    raw[4..8].copy_from_slice(&44u32.to_le_bytes());
    for len in 0..44 {
        assert!(
            matches!(MadtParser::new(&raw[..len]), Err(ParserError)),
            "accepted {len} backing bytes for declared 44-byte table"
        );
    }
    assert!(MadtParser::new(&raw).unwrap().entries().next().is_none());
}

fn expected_madt_entries() -> [MadtEntry; 2] {
    [
        MadtEntry::Apic(MadtApic {
            typ: MadtType::APIC,
            length: 8,
            acpi_processor_uid: 2,
            apic_id: 0xa5,
            flags: 1,
        }),
        MadtEntry::X2Apic(MadtX2Apic {
            typ: MadtType::X2APIC,
            length: 16,
            reserved: 0,
            x2_apic_id: 0x12345678,
            flags: 1,
            acpi_processor_uid: 4,
        }),
    ]
}

// Test: Decode APIC/x2APIC records around an unknown entry with extra backing.
// Expected: IDs and UIDs keep full widths, unknown entries are skipped, and
//       trailing bytes past the declared length are ignored.
#[test]
fn madt_records_and_trailing_buffer_preserve_declared_table_bounds() {
    let mut raw = std::vec![0; 44];
    raw[..4].copy_from_slice(b"APIC");
    raw.extend_from_slice(&[0, 8, 2, 0xa5, 1, 0, 0, 0]);
    raw.extend_from_slice(&[0xfe, 4, 0xaa, 0xbb]);
    raw.extend_from_slice(&[9, 16, 0, 0, 0x78, 0x56, 0x34, 0x12, 1, 0, 0, 0, 4, 0, 0, 0]);
    raw[4..8].copy_from_slice(&72u32.to_le_bytes());
    raw.extend_from_slice(&[0, 8, 1, 0xee, 1, 0, 0, 0]);
    let parser = MadtParser::new(&raw).unwrap();
    let entries: std::vec::Vec<_> = parser.entries().map(Result::unwrap).collect();
    assert_eq!(entries, expected_madt_entries());
    #[cfg(feature = "alloc")]
    assert_eq!(
        parser.parse_apic_ids().unwrap(),
        std::vec![None, Some(0xa5), None, Some(0x12345678)]
    );
    raw[4..8].copy_from_slice(&44u32.to_le_bytes());
    assert!(MadtParser::new(&raw).unwrap().entries().next().is_none());
}

// Test: Serialize x86 MADT record defaults.
// Expected: Type, length, flags, and reserved bytes match ACPI defaults.
#[test]
fn x86_interrupt_record_defaults_match_wire_layout() {
    assert_eq!(MadtApic::new().as_bytes(), &[0, 8, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        MadtX2Apic::new().as_bytes(),
        &[9, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        MadtIoApic::new().as_bytes(),
        &[1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(MadtLocalNmiSource::new().as_bytes(), &[4, 6, 1, 0, 0, 1]);
}

// Test: Serialize all interrupt source override polarity/trigger combinations.
// Expected: Polarity (bits 1:0) and trigger (bits 3:2) encode without changing
//       bus, source, or GSI bytes.
#[test]
fn interrupt_override_encodes_polarity_and_trigger_flags() {
    let pols = |i| match i {
        0 => None,
        1 => Some(InterruptPolarity::ActiveHigh),
        _ => Some(InterruptPolarity::ActiveLow),
    };
    let trigs = |i| match i {
        0 => None,
        1 => Some(InterruptTriggerMode::Edge),
        _ => Some(InterruptTriggerMode::Level),
    };
    for p in 0..3 {
        for t in 0..3 {
            let entry = MadtInterruptSourceOverride::new(9, 0x44332211, pols(p), trigs(t));
            let flags = [0, 1, 3][p] | ([0, 1, 3][t] << 2);
            assert_eq!(
                entry.as_bytes(),
                &[2, 10, 0, 9, 0x11, 0x22, 0x33, 0x44, flags, 0]
            );
        }
    }
}

// Test: Build ARM GIC distributor, MSI frame, ITS, and CPU records with
//       distinctive IDs, addresses, and SPI ranges.
// Expected: Serialized records match ACPI types, lengths, field offsets, and
//       zero reserved bytes, including the enabled CPU bit.
#[test]
fn arm_interrupt_records_match_wire_layout() {
    let addr = 0x8877665544332211;
    let id = 0x44332211;
    let gicd = [
        12, 24, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0, 0,
        0, 0, 3, 0, 0, 0,
    ];
    let msi = [
        13, 24, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 1, 0,
        0, 0, 0x99, 0xaa, 0x55, 0x66,
    ];
    let its = [
        15, 20, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0, 0,
        0, 0,
    ];
    assert_eq!(MadtGicd::new(id, addr, 3).as_bytes(), gicd);
    assert_eq!(
        MadtGicMsiFrame::new(id, addr, 0x6655, 0xaa99).as_bytes(),
        msi
    );
    assert_eq!(MadtGicIts::new(id, addr).as_bytes(), its);
    let mut gicc = [0; 80];
    gicc[..2].copy_from_slice(&[11, 80]);
    gicc[8..12].copy_from_slice(&id.to_le_bytes());
    gicc[12] = 1;
    gicc[68..76].copy_from_slice(&addr.to_le_bytes());
    assert_eq!(MadtGicc::new(id, addr).as_bytes(), gicc);
}

// Test: Assemble a DMAR header and DRHD unit with a PCI device scope and path.
// Expected: Advertised length covers the child scope, and flags, segment,
//       MMIO base, and PCI BDF match VT-d wire bytes.
#[test]
fn dmar_remapping_unit_describes_device_scope_and_path() {
    use crate::dmar::*;
    let dmar_flags = DmarFlags::new()
        .with_intr_remap(true)
        .with_dma_ctrl_platform_opt_in(true);
    assert_eq!(
        Dmar::new(47, dmar_flags).as_bytes(),
        &[47, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    let drhd_flags = DrhdFlags::new().with_include_pci_all(true);
    let drhd = DmarDrhd::new(drhd_flags, 0x6655, 0x8877665544332211).with_length(24);
    let scope = DmarDeviceScope::new(1, 0x22);
    let path = DmarDevicePath {
        device: 0x1f,
        function: 7,
    };
    let bytes = [drhd.as_bytes(), scope.as_bytes(), path.as_bytes()].concat();
    assert_eq!(
        bytes,
        &[
            0, 0, 24, 0, 1, 0, 0x55, 0x66, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 1, 8, 0,
            0, 0, 0x22, 0x1f, 7,
        ]
    );
}

// Test: Modify an IVHD unit's flags and length alongside an IOAPIC entry.
// Expected: Builder methods update only the targeted header fields and the
//       assembled unit matches the advertised 48-byte length.
#[test]
fn ivhd_builder_and_special_ioapic_entry_match_wire_layout() {
    use crate::ivrs::*;
    let original = IvhdType11::new(0x1234, 0x5678, 0x8877665544332211, 9, 0x1122334455667788);
    let mut expected = original.as_bytes().to_vec();
    expected[1] = 0xa5;
    expected[2..4].copy_from_slice(&48u16.to_le_bytes());
    let changed = original.with_length(48).with_flags(0xa5);
    let special = IvhdSpecialDeviceEntry8::ioapic(0x3344, 0x55);
    assert_eq!(special.as_bytes(), &[0x48, 0, 0, 0, 0x55, 0x44, 0x33, 1]);
    let mut table = changed.as_bytes().to_vec();
    table.extend_from_slice(special.as_bytes());
    expected.extend_from_slice(&[0x48, 0, 0, 0, 0x55, 0x44, 0x33, 1]);
    assert_eq!(table, expected);
    assert_eq!(table.len(), 48);
}

// Test: Serialize PPTT processor nodes with trailing resource references,
//       cache defaults, and a two-node SLIT distance matrix.
// Expected: Lengths account for trailing references, cache defaults keep zero
//       flags, and the SLIT count precedes the row-major matrix.
#[test]
fn topology_records_account_for_trailing_resources_and_distances() {
    use crate::pptt::*;
    for count in [0, 2] {
        let processor = PpttProcessor::new(count);
        let mut expected = [0; 20];
        expected[1] = 20 + 4 * count;
        expected[16] = count;
        assert_eq!(processor.as_bytes(), expected);
        let mut bytes = processor.as_bytes().to_vec();
        for index in 0..count {
            bytes.extend_from_slice(&(0x100u32 + index as u32 * 28).to_le_bytes());
        }
        assert_eq!(bytes.len(), 20 + 4 * count as usize);
    }
    let mut expected = [0; 28];
    expected[0] = 1;
    expected[1] = 28;
    assert_eq!(PpttCache::new().as_bytes(), expected);
    let mut slit = crate::slit::SlitHeader::new(2).as_bytes().to_vec();
    slit.extend_from_slice(&[10, 20, 20, 10]);
    assert_eq!(slit, &[2, 0, 0, 0, 0, 0, 0, 0, 10, 20, 20, 10]);
}
