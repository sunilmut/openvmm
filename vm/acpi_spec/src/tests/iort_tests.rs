// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for ACPI IORT node wire serialization.

use crate::iort::*;
use std::vec::Vec;
use zerocopy::IntoBytes;

fn header(kind: u8, length: u16, revision: u8, id: u32, count: u32, offset: u32) -> Vec<u8> {
    let mut bytes = std::vec![kind];
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.push(revision);
    for value in [id, count, offset] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes
}

// Test: Build IORT header, root-complex, ITS, and ID-mapping nodes with zero
//       and multiple trailing entries and both ATS modes.
// Expected: Serialized lengths, offsets, revisions, and reserved zeroes match
//       the ACPI IORT specification ABI.
#[test]
fn root_complex_and_its_nodes_describe_trailing_arrays() {
    assert_eq!(
        Iort::new(4).as_bytes(),
        &[4, 0, 0, 0, 48, 0, 0, 0, 0, 0, 0, 0]
    );
    for count in [0, 2] {
        for ats in [false, true] {
            let root = IortPciRootComplex::new(0x44332211, 0x6655, count, ats);
            let off = if count == 0 { 0 } else { 36 };
            let mut exp = header(2, 36 + count as u16 * 20, 3, 0x44332211, count, off);
            exp.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 3]);
            exp.extend_from_slice(&u32::from(ats).to_le_bytes());
            exp.extend_from_slice(&[0x55, 0x66, 0, 0, 64, 0, 0, 0]);
            assert_eq!(root.as_bytes(), exp);
        }
        let its = IortItsGroup::new(0x44332211, count);
        let mut exp = header(0, 20 + count as u16 * 4, 1, 0x44332211, 0, 0);
        exp.extend_from_slice(&count.to_le_bytes());
        assert_eq!(its.as_bytes(), exp);
    }
    let flags = IortIdMappingFlags::new().with_single_mapping(true);
    let mapping = IortIdMapping::new(0x102, 0x304, 0x506, 0x708, flags);
    assert_eq!(
        mapping.as_bytes(),
        &[2, 1, 0, 0, 4, 3, 0, 0, 6, 5, 0, 0, 8, 7, 0, 0, 1, 0, 0, 0]
    );
}

// Test: Serialize SMMUv3 nodes with no mappings and with an explicit device-ID
//       mapping index.
// Expected: COHACC is always set, DEVICEID_VALID is conditional, and mapping
//       offsets, lengths, and interrupts preserve exact little-endian values.
#[test]
fn smmu_nodes_encode_mapping_flags_and_interrupts() {
    for count in [0, 2] {
        let base = 0x8877665544332211;
        let node = IortSmmuV3::new_with_device_id_mapping(7, base, count, 0x1122, 0x3344, 1);
        let off = if count == 0 { 0 } else { 68 };
        let mut exp = header(4, 68 + count as u16 * 20, 5, 7, count, off);
        exp.extend_from_slice(&base.to_le_bytes());
        exp.extend_from_slice(&(if count == 0 { 1u32 } else { 17u32 }).to_le_bytes());
        exp.extend_from_slice(&[0; 16]);
        for value in [0x1122u32, 0, 0x3344, 0, 0, 1] {
            exp.extend_from_slice(&value.to_le_bytes());
        }
        assert_eq!(node.as_bytes(), exp);
        let default = IortSmmuV3::new(7, base, count, 0x1122, 0x3344);
        exp[64..68].copy_from_slice(&[0; 4]);
        assert_eq!(default.as_bytes(), exp);
    }
}

fn assert_rmr_layout(count: u32, ranges: u32) {
    let desc_bytes = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x89, 0x67, 0x45, 0x23, 1, 0, 0, 0, 0, 0,
        0, 0,
    ];
    let rmr_flags = IortRmrFlags::new()
        .with_remap_permitted(true)
        .with_access_privilege(true);
    let node = IortRmr::new(9, rmr_flags, ranges, count);
    let map_off = if count == 0 { 0 } else { 28 };
    let desc_off = if ranges == 0 { 0 } else { 28 + 20 * count };
    let mut exp = header(6, 28 + 20 * (count + ranges) as u16, 3, 9, count, map_off);
    for value in [3, ranges, desc_off] {
        exp.extend_from_slice(&value.to_le_bytes());
    }
    assert_eq!(node.as_bytes(), exp);
    let mut wire = node.as_bytes().to_vec();
    for _ in 0..count {
        let m = IortIdMapping::new(1, 2, 3, 48, IortIdMappingFlags::new());
        wire.extend_from_slice(m.as_bytes());
    }
    for _ in 0..ranges {
        wire.extend_from_slice(IortRmrDescriptor::new(0x8877665544332211, 0x123456789).as_bytes());
    }
    assert_eq!(wire.len(), 28 + 20 * (count + ranges) as usize);
    if ranges > 0 {
        let off = desc_off as usize;
        assert_eq!(&wire[off..off + 20], &desc_bytes);
    }
}

// Test: Assemble RMR nodes with absent/present mappings and descriptors.
// Expected: Header lengths cover the whole node, mappings precede descriptors
//       at advertised offsets, and descriptor fields are exact.
#[test]
fn reserved_memory_nodes_locate_mappings_before_descriptors() {
    for count in [0, 2] {
        for ranges in [0, 2] {
            assert_rmr_layout(count, ranges);
        }
    }
}
