// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration unit tests for ACPI image builder, DSDT, SSDT, and resources.

use crate::aml::resources::CurrentResourceSettings;
use crate::aml::resources::Interrupt;
use crate::builder::Builder;
use crate::builder::OemInfo;
use crate::builder::Table;
use crate::dsdt::AmlObject;
use crate::dsdt::Dsdt;
use crate::dsdt::PciRoutingTable;
use crate::dsdt::PciRoutingTableEntry;
use crate::ssdt::PcieHostBridgeEntry;
use crate::ssdt::Ssdt;
use acpi_spec::madt;
use alloc::vec;
use alloc::vec::Vec;
use memory_range::MemoryRange;
use test_with_tracing::test;
use zerocopy::IntoBytes;

const OEM: OemInfo = OemInfo {
    oem_id: *b"UNITVM",
    oem_tableid: *b"TESTTABL",
    oem_revision: 0x1234,
    creator_id: *b"TEST",
    creator_revision: 0x5678,
};

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |sum, &byte| sum.wrapping_add(byte))
}

fn verify_table(bytes: &[u8], signature: &[u8; 4]) {
    assert_eq!(&bytes[..4], signature);
    assert_eq!(u32_at(bytes, 4) as usize, bytes.len());
    assert_eq!(checksum(bytes), 0);
}

fn table_at(bytes: &[u8], base: u64, address: u64) -> &[u8] {
    let offset = usize::try_from(address - base).unwrap();
    assert_eq!(offset % 8, 0);
    &bytes[offset..offset + u32_at(bytes, offset + 4) as usize]
}

fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

fn memory_resources(bytes: &[u8]) -> Vec<(u64, u64, u64)> {
    bytes
        .windows(46)
        .filter(|r| r[..3] == [0x8a, 0x2b, 0])
        .map(|r| (u64_at(r, 14), u64_at(r, 22), u64_at(r, 38)))
        .collect()
}

fn interrupts(bytes: &[u8]) -> Vec<(u8, u32)> {
    bytes
        .windows(9)
        .filter(|r| r[..3] == [0x89, 6, 0])
        .map(|r| {
            assert_eq!(r[4], 1);
            (r[3], u32_at(r, 5))
        })
        .collect()
}

fn build_sample_image(base: u64) -> (Vec<u8>, Vec<u8>, [u64; 3], Vec<u8>, Vec<u8>) {
    let mut builder = Builder::new(base, OEM);
    let dsdt = Dsdt::new().to_bytes();
    let dsdt_addr = builder.append_raw(&dsdt);
    let iso = madt::MadtInterruptSourceOverride::new(0, 2, None, None);
    let madt = madt::Madt {
        apic_addr: 0xfee0_0000,
        flags: madt::MadtFlags::new().with_pcat_compat(true).into(),
    };
    let madt_addr = builder.append(&Table::new_dyn(
        5,
        Some(*b"OVERRIDE"),
        &madt,
        &[iso.as_bytes()],
    ));
    let srat = Table::new(3, None, &acpi_spec::srat::SratHeader::new()).to_vec(&OEM);
    let srat_addr = builder.append_raw(&srat);
    let (rsdp, image) = builder.build();
    (rsdp, image, [dsdt_addr, madt_addr, srat_addr], dsdt, srat)
}

// Test: Build an image above 4 GiB with raw DSDT/SRAT and typed MADT tables.
// Expected: RSDP/XSDT keep 64-bit pointers, omit DSDT from XSDT, zero-pad
//       8-byte alignment gaps, and carry valid checksums.
#[test]
fn complete_image_preserves_root_pointers_alignment_and_checksums() {
    const BASE: u64 = 0x1_0000_1000;
    let (rsdp, image, [dsdt_addr, madt_addr, srat_addr], dsdt, srat) = build_sample_image(BASE);
    assert_eq!(
        (&rsdp[..8], rsdp[15], u32_at(&rsdp, 16)),
        (&b"RSD PTR "[..], 2, 0)
    );
    assert_eq!(u32_at(&rsdp, 20) as usize, rsdp.len());
    assert_eq!((checksum(&rsdp[..20]), checksum(&rsdp)), (0, 0));
    assert_eq!(&rsdp[9..15], &OEM.oem_id);
    assert_eq!(table_at(&image, BASE, dsdt_addr), dsdt);
    assert_eq!(table_at(&image, BASE, srat_addr), srat);
    let xsdt = table_at(&image, BASE, u64_at(&rsdp, 24));
    verify_table(xsdt, b"XSDT");
    assert_eq!(&xsdt[16..24], &OEM.oem_tableid);
    let ptrs: Vec<_> = xsdt[36..].chunks_exact(8).map(|p| u64_at(p, 0)).collect();
    assert_eq!(ptrs, [madt_addr, srat_addr]);
    for addr in [dsdt_addr, madt_addr, srat_addr] {
        let len = table_at(&image, BASE, addr).len();
        let end = (addr - BASE) as usize + len;
        assert!(image[end..end.next_multiple_of(8)].iter().all(|&b| b == 0));
    }
}

// Test: Verify a dynamically constructed MADT inside an image above 4 GiB.
// Expected: Revision, OEM override fields, creator metadata, fixed MADT body,
//       and trailing ISO record survive image assembly verbatim.
#[test]
fn typed_madt_in_image_preserves_oem_override_and_trailing_records() {
    const BASE: u64 = 0x1_0000_1000;
    let (_, image, [_, madt_addr, _], _, _) = build_sample_image(BASE);
    let emitted = table_at(&image, BASE, madt_addr);
    verify_table(emitted, b"APIC");
    assert_eq!(emitted[8], 5);
    assert_eq!(&emitted[10..16], &OEM.oem_id);
    assert_eq!(&emitted[16..24], b"OVERRIDE");
    assert_eq!(u32_at(emitted, 24), OEM.oem_revision);
    assert_eq!(&emitted[28..32], &OEM.creator_id);
    assert_eq!(u32_at(emitted, 32), OEM.creator_revision);
    let madt = madt::Madt {
        apic_addr: 0xfee0_0000,
        flags: madt::MadtFlags::new().with_pcat_compat(true).into(),
    };
    let iso = madt::MadtInterruptSourceOverride::new(0, 2, None, None);
    assert_eq!(&emitted[36..44], madt.as_bytes());
    assert_eq!(&emitted[44..], iso.as_bytes());
}

// Test: Build an image without any supplied tables.
// Expected: A valid RSDP points to an empty XSDT at the requested base address
//       with zeroed trailing alignment bytes.
#[test]
fn empty_image_still_has_valid_root_tables() {
    let (rsdp, image) = Builder::new(0x8000, OEM).build();
    assert_eq!(u64_at(&rsdp, 24), 0x8000);
    assert_eq!(checksum(&rsdp[..20]), 0);
    assert_eq!(checksum(&rsdp), 0);
    let xsdt = table_at(&image, 0x8000, 0x8000);
    verify_table(xsdt, b"XSDT");
    assert_eq!(xsdt.len(), 36);
    assert_eq!(&image[36..], &[0; 4]);
}

// Test: Encode PCI interrupt routes using a direct GSI and a named link.
// Expected: The AML package contains both four-element entries with exact
//       address, pin, source, and source-index wire encodings.
#[test]
fn routing_table_encodes_direct_and_link_sources() {
    let mut table = PciRoutingTable::new();
    table.add_entry(PciRoutingTableEntry {
        address: 0x0002_ffff,
        pin: 0,
        source: None,
        source_index: 11,
    });
    table.add_entry(PciRoutingTableEntry {
        address: 0x0003_0001,
        pin: 1,
        source: Some(b"LNKA".to_vec()),
        source_index: 0,
    });
    assert_eq!(
        table.to_bytes(),
        [
            0x08, b'_', b'P', b'R', b'T', 0x12, 0x23, 2, 0x12, 0x0e, 4, 0x0c, 0xff, 0xff, 2, 0, 0,
            0, 0x0c, 11, 0, 0, 0, 0x12, 0x11, 4, 0x0c, 1, 0, 3, 0, 1, b'L', b'N', b'K', b'A', 0x0c,
            0, 0, 0, 0,
        ]
    );
}

// Test: Generate a legacy PCI root with explicit/wildcard routes, optional
//       high MMIO, and a VMBus child under the PCI root.
// Expected: AML exposes configured ranges/routes and places VMBus under PCI0
//       without an unsolicited interrupt resource.
#[test]
fn legacy_pci_resources_and_vmbus_parent_match_configuration() {
    let low = MemoryRange::new(0x8000_0000..0x9000_0000);
    for high in [
        MemoryRange::new(0..0),
        MemoryRange::new(0x1_0000_0000..0x1_1000_0000),
    ] {
        let mut dsdt = Dsdt::new();
        dsdt.add_pci(low, high, &[((2, Some(3)), 5), ((7, None), 11)]);
        dsdt.add_vmbus(true, None);
        let bytes = dsdt.to_bytes();
        verify_table(&bytes, b"DSDT");
        assert!(contains(&bytes, b"\\\x2f\x03_SB_PCI0VMBS"));
        assert!(contains(
            &bytes,
            &[0x0c, 3, 0, 2, 0, 0, 0, 0x0c, 5, 0, 0, 0]
        ));
        assert!(contains(
            &bytes,
            &[0x0c, 0xff, 0xff, 7, 0, 0, 0, 0x0c, 11, 0, 0, 0]
        ));
        let mut expected = vec![(low.start(), low.end() - 1, low.len())];
        if !high.is_empty() {
            expected.push((high.start(), high.end() - 1, high.len()));
        }
        assert_eq!(memory_resources(&bytes), expected);
        assert!(interrupts(&bytes).is_empty());
    }
}

// Test: Generate VMBus under a non-PCI MMIO module across low/high window
//       combinations and with an interrupt.
// Expected: Only non-empty windows appear, the interrupt is edge-triggered,
//       and status methods target STA_.
#[test]
fn mmio_module_omits_empty_windows_and_describes_vmbus_interrupt() {
    let low = MemoryRange::new(0x9000_0000..0xa000_0000);
    let high = MemoryRange::new(0x2_0000_0000..0x2_1000_0000);
    for (l, h) in [
        (MemoryRange::EMPTY, MemoryRange::EMPTY),
        (low, MemoryRange::EMPTY),
        (MemoryRange::EMPTY, high),
    ] {
        let mut dsdt = Dsdt::new();
        dsdt.add_mmio_module(l, h);
        dsdt.add_vmbus(false, Some(30));
        let bytes = dsdt.to_bytes();
        verify_table(&bytes, b"DSDT");
        assert!(contains(&bytes, b"\\\x2f\x03_SB_VMODVMBS"));
        let expected: Vec<_> = [l, h]
            .into_iter()
            .filter(|r| !r.is_empty())
            .map(|r| (r.start(), r.end() - 1, r.len()))
            .collect();
        assert_eq!(memory_resources(&bytes), expected);
        assert_eq!(interrupts(&bytes), [(3, 30)]);
        assert!(contains(&bytes, b"\x7bSTA_\x0a\x0dSTA_"));
        assert!(contains(&bytes, b"\x7dSTA_\x0a\x0fSTA_"));
        assert!(contains(&bytes, b"\xa4STA_"));
    }
}

// Test: Generate legacy and SBSA UART descriptions through public helpers.
// Expected: Legacy UART uses exclusive edge IRQ; SBSA advertises MMIO range,
//       ARM hardware ID, UID, and exclusive level-triggered interrupt.
#[test]
fn uart_helpers_expose_architecture_appropriate_resources() {
    let mut legacy = Dsdt::new();
    legacy.add_uart(b"\\_SB.UAR1", b"COM1", 1, 0x3f8, 4);
    let bytes = legacy.to_bytes();
    verify_table(&bytes, b"DSDT");
    assert_eq!(interrupts(&bytes), [(3, 4)]);
    assert!(contains(&bytes, b"COM1\0"));
    let mut sbsa = Dsdt::new();
    sbsa.add_sbsa_uart(b"\\_SB.UAR2", 2, 0x0900_0000, 0x1000, 33);
    let bytes = sbsa.to_bytes();
    verify_table(&bytes, b"DSDT");
    assert!(contains(&bytes, b"\x08_HID\x0dARMH0011\0"));
    assert!(contains(&bytes, b"\x08_UID\x0a\x02"));
    assert_eq!(interrupts(&bytes), [(1, 33)]);
    assert_eq!(
        memory_resources(&bytes),
        [(0x0900_0000, 0x0900_0fff, 0x1000)]
    );
}

// IGNORED: PciRoutingTable writes the pin as a raw byte. Pin two therefore
//       produces an invalid AML opcode instead of a BytePrefix integer.
//
// Test: Encode a PCI INTC route, whose zero-based pin number is two.
// Expected: AML represents two as BytePrefix followed by 2, rather than
//       treating the pin value as an AML opcode.
#[test]
#[ignore = "product regression: PCI pin two is not encoded as an AML integer"]
fn routing_pin_two_uses_an_aml_integer_encoding() {
    let mut table = PciRoutingTable::new();
    table.add_entry(PciRoutingTableEntry {
        address: 0x0002_ffff,
        pin: 2,
        source: None,
        source_index: 11,
    });
    assert_eq!(
        table.to_bytes(),
        [
            0x08, b'_', b'P', b'R', b'T', 0x12, 0x12, 1, 0x12, 0x0f, 4, 0x0c, 0xff, 0xff, 2, 0,
            0x0a, 2, 0, 0x0c, 11, 0, 0, 0,
        ]
    );
}

// Test: Combine shared wake-capable, producer, and exclusive edge-triggered
//       extended interrupts in one _CRS buffer, including 32-bit GSIs.
// Expected: Each descriptor keeps its flags and full GSI, with exact buffer
//       length and trailing resource end tag.
#[test]
fn extended_interrupt_resources_preserve_independent_attributes() {
    let mut shared = Interrupt::new(0x1_2345);
    shared.is_shared = true;
    shared.is_low_polarity = true;
    shared.is_wake_capable = true;
    let mut producer = Interrupt::new(4);
    producer.is_consumer = false;
    producer.is_edge_triggered = true;
    let mut exclusive = Interrupt::new(u32::MAX);
    exclusive.is_edge_triggered = true;
    exclusive.is_low_polarity = true;
    exclusive.is_wake_capable = true;

    let mut crs = CurrentResourceSettings::new();
    for interrupt in [&shared, &producer, &exclusive] {
        crs.add_resource(interrupt);
    }
    let bytes = crs.to_bytes();
    assert_eq!(
        &bytes[..9],
        &[0x08, b'_', b'C', b'R', b'S', 0x11, 32, 0x0a, 29]
    );
    assert_eq!(bytes.len(), 38);
    assert_eq!(
        interrupts(&bytes),
        [(0x1d, 0x1_2345), (0x02, 4), (0x17, u32::MAX)]
    );
    assert_eq!(&bytes[36..], &[0x79, 0]);
}

const CXL_IDENTITY: [u8; 76] = [
    b'P', b'9', b'9', b'9', 8, b'_', b'H', b'I', b'D', 0x0d, b'A', b'C', b'P', b'I', b'0', b'0',
    b'1', b'6', 0, 8, b'_', b'C', b'I', b'D', 0x12, 12, 2, 0x0c, 0x41, 0xd0, 0x0a, 3, 0x0c, 0x41,
    0xd0, 0x0a, 8, 8, b'_', b'U', b'I', b'D', 0x0b, 0xe7, 3, 8, b'_', b'S', b'E', b'G', 0x0b, 0x34,
    0x12, 8, b'_', b'B', b'B', b'N', 0x0a, 128, 8, b'_', b'C', b'C', b'A', 1, 8, b'_', b'P', b'X',
    b'M', 0x0c, 0x78, 0x56, 0x34, 0x12,
];

const CXL_OSC: [u8; 110] = [
    0x14, 0x4d, 6, b'_', b'O', b'S', b'C', 4, 0x8a, 0x6b, 0, b'S', b'T', b'S', b'0', 0xa0, 0x1d,
    0x93, 0x68, 0x11, 0x13, 0x0a, 16, 0x5b, 0x4d, 0xdb, 0x33, 0xf7, 0x1f, 0x1c, 0x40, 0x96, 0x57,
    0x74, 0x41, 0xc0, 0x3d, 0xd7, 0x66, 0x70, 0, b'S', b'T', b'S', b'0', 0xa1, 0x3e, 0xa0, 0x2f,
    0x93, 0x68, 0x11, 0x13, 0x0a, 16, 0x0b, 0xd5, 0xf2, 0x68, 0x69, 0xc4, 0x8a, 0x4d, 0xbd, 0x3d,
    0x94, 0x1a, 0x10, 0x3f, 0xd3, 0xfc, 0xa0, 10, 0x93, 0x69, 1, 0x70, 0, b'S', b'T', b'S', b'0',
    0xa1, 12, 0x7d, b'S', b'T', b'S', b'0', 0x0a, 2, b'S', b'T', b'S', b'0', 0xa1, 12, 0x7d, b'S',
    b'T', b'S', b'0', 0x0a, 4, b'S', b'T', b'S', b'0', 0xa4, 0x6b,
];

const CXL_BUS_RANGE: [u8; 16] = [0x88, 13, 0, 2, 12, 0, 0, 0, 128, 0, 255, 0, 0, 0, 128, 0];

fn count_matches(bytes: &[u8], needle: &[u8]) -> usize {
    bytes.windows(needle.len()).filter(|w| *w == needle).count()
}

// Test: Build a CXL PCIe bridge with full-width segment, NUMA domain, and ECAM.
// Expected: Identity, bus range, ECAM memory resource, and complete _OSC
//       negotiation method match the exact AML wire encoding.
#[test]
fn cxl_bridge_preserves_identity_and_negotiation_wire_method() {
    let mut ssdt = Ssdt::new();
    ssdt.add_pcie(PcieHostBridgeEntry {
        index: 999,
        segment: 0x1234,
        start_bus: 128,
        end_bus: 255,
        ecam_range: MemoryRange::new(0x2_0000_0000..0x2_0800_0000),
        low_mmio: MemoryRange::EMPTY,
        high_mmio: MemoryRange::EMPTY,
        cxl: true,
        vnode: Some(0x1234_5678),
        preserve_boot_config: false,
    });
    let bytes = ssdt.to_bytes();
    verify_table(&bytes, b"SSDT");
    assert!(contains(&bytes, &CXL_IDENTITY));
    assert_eq!(count_matches(&bytes, &CXL_OSC), 1);
    assert!(contains(&bytes, &CXL_BUS_RANGE));
    let expected_ecam = [(0x2_0000_0000, 0x2_07ff_ffff, 0x0800_0000)];
    assert_eq!(memory_resources(&bytes), expected_ecam);
    assert_eq!(ssdt.to_bytes(), bytes);
}

const PCI_DSM: [u8; 53] = [
    0x14, 0x34, b'_', b'D', b'S', b'M', 4, 0xa0, 0x29, 0x93, 0x68, 0x11, 0x13, 0x0a, 16, 0xd0,
    0x37, 0xc9, 0xe5, 0x53, 0x35, 0x7a, 0x4d, 0x91, 0x17, 0xea, 0x4d, 0x19, 0xc3, 0x43, 0x4d, 0xa0,
    9, 0x93, 0x6a, 0, 0xa4, 0x11, 3, 1, 0x21, 0xa0, 7, 0x93, 0x6a, 0x0a, 5, 0xa4, 0, 0xa4, 0x11, 2,
    0,
];

// Test: Emit a PCIe SSDT bridge with preserve_boot_config enabled.
// Expected: The complete _DSM wire method appears once and advertises
//       functions 0 and 5 for the PCI firmware UUID.
#[test]
fn pcie_ssdt_preserve_boot_config_emits_exact_dsm_wire_method() {
    let mut ssdt = Ssdt::new();
    ssdt.add_pcie(PcieHostBridgeEntry {
        index: 0,
        segment: 0,
        start_bus: 0,
        end_bus: 255,
        ecam_range: MemoryRange::new(0x1000_0000..0x2000_0000),
        low_mmio: MemoryRange::new(0xdc00_0000..0xe000_0000),
        high_mmio: MemoryRange::new(0x10_0000_0000..0x10_4000_0000),
        cxl: false,
        vnode: None,
        preserve_boot_config: true,
    });
    let bytes = ssdt.to_bytes();
    verify_table(&bytes, b"SSDT");
    assert_eq!(
        bytes
            .windows(PCI_DSM.len())
            .filter(|w| *w == PCI_DSM)
            .count(),
        1
    );
}
