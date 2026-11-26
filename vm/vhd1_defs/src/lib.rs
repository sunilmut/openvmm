// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! VHD1 file format definitions.
//!
//! Currently incomplete (missing defs for non-fixed disks).

#![expect(missing_docs)]
#![forbid(unsafe_code)]
#![no_std]

use self::packed_nums::*;
use guid::Guid;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

#[expect(non_camel_case_types)]
mod packed_nums {
    pub type u32_be = zerocopy::U32<zerocopy::BigEndian>;
    pub type u64_be = zerocopy::U64<zerocopy::BigEndian>;
}

#[repr(C)]
#[derive(Copy, Clone, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct VhdFooter {
    pub cookie: u64_be,
    pub features: u32_be,
    pub file_format_version: u32_be,
    pub data_offset: u64_be,
    pub time_stamp: u32_be,
    pub creator_application: u32_be,
    pub creator_version: u32_be,
    pub creator_host_os: u32_be,
    pub original_size: u64_be,
    pub current_size: u64_be,
    pub disk_geometry: u32_be,
    pub disk_type: u32_be,
    pub checksum: u32_be,
    pub unique_id: Guid,
    pub saved_state: u8,
    pub reserved: [u8; 427],
}

impl VhdFooter {
    pub const LEN: u64 = 512;
    pub const ALIGNMENT: u64 = 512;

    pub const COOKIE_MAGIC: u64_be = u64_be::from_bytes(*b"conectix");
    pub const FEATURE_MASK: u32 = 0x2;
    pub const FILE_FORMAT_VERSION_MAGIC: u32 = 0x00010000;
    pub const FIXED_DATA_OFFSET: u64 = !0;
    pub const CREATOR_VERSION_MAGIC: u32 = 0x000a0000;
    pub const DISK_TYPE_FIXED: u32 = 2;

    pub fn new_fixed(size: u64, guid: Guid) -> Self {
        let mut footer = Self {
            cookie: Self::COOKIE_MAGIC,
            features: Self::FEATURE_MASK.into(),
            file_format_version: Self::FILE_FORMAT_VERSION_MAGIC.into(),
            data_offset: Self::FIXED_DATA_OFFSET.into(),
            creator_version: Self::CREATOR_VERSION_MAGIC.into(),
            original_size: size.into(),
            current_size: size.into(),
            disk_type: Self::DISK_TYPE_FIXED.into(),
            ..FromZeros::new_zeroed()
        };

        footer.unique_id = guid;
        footer.checksum = footer.compute_checksum().into();
        footer
    }

    pub fn compute_checksum(&self) -> u32 {
        !(self.as_bytes().iter().map(|b| *b as u32).sum::<u32>()
            - self
                .checksum
                .as_bytes()
                .iter()
                .map(|b| *b as u32)
                .sum::<u32>())
    }
}

#[cfg(test)]
mod tests {
    use super::VhdFooter;
    use guid::Guid;
    use test_with_tracing::test;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    const FOOTER_LEN: usize = VhdFooter::LEN as usize;
    const TEST_DISK_SIZE: u64 = 0x1234_5678_9abc_de00;
    const TEST_GUID: Guid = guid::guid!("11223344-5566-7788-99aa-bbccddeeff00");
    const TEST_GUID_WIRE_BYTES: [u8; 16] = [
        0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ];
    const EXPECTED_CHECKSUM: u32 = 0xffff_e613;
    const MUTATED_CHECKSUM: u32 = 0xffff_e513;
    const STALE_CHECKSUM: u32 = 0x1234_5678;
    const CHECKSUM_OFFSET: usize = 64;
    const SAVED_STATE_OFFSET: usize = 84;
    const LAST_RESERVED_OFFSET: usize = FOOTER_LEN - 1;
    const SAVED_STATE_ENABLED: u8 = 1;
    const RESERVED_SENTINEL: u8 = 0xff;

    fn fixed_footer_bytes(size: u64, guid_wire: &[u8; 16], checksum: u32) -> [u8; FOOTER_LEN] {
        let mut bytes = [0; FOOTER_LEN];
        bytes[0..8].copy_from_slice(VhdFooter::COOKIE_MAGIC.as_bytes());
        bytes[8..12].copy_from_slice(&VhdFooter::FEATURE_MASK.to_be_bytes());
        bytes[12..16].copy_from_slice(&VhdFooter::FILE_FORMAT_VERSION_MAGIC.to_be_bytes());
        bytes[16..24].copy_from_slice(&VhdFooter::FIXED_DATA_OFFSET.to_be_bytes());
        bytes[32..36].copy_from_slice(&VhdFooter::CREATOR_VERSION_MAGIC.to_be_bytes());
        bytes[40..48].copy_from_slice(&size.to_be_bytes());
        bytes[48..56].copy_from_slice(&size.to_be_bytes());
        bytes[60..64].copy_from_slice(&VhdFooter::DISK_TYPE_FIXED.to_be_bytes());
        bytes[CHECKSUM_OFFSET..CHECKSUM_OFFSET + 4].copy_from_slice(&checksum.to_be_bytes());
        bytes[68..84].copy_from_slice(guid_wire);
        bytes
    }

    // Test: Create fixed-disk metadata with a capacity above 32 bits and a
    //       mixed-byte GUID.
    // Expected: The entire footer matches the big-endian on-disk fixture,
    //           including capacity, fixed-disk marker, GUID byte order,
    //           checksum, and zero padding.
    #[test]
    fn fixed_footer_matches_disk_fixture() {
        let footer = VhdFooter::new_fixed(TEST_DISK_SIZE, TEST_GUID);
        let expected = fixed_footer_bytes(TEST_DISK_SIZE, &TEST_GUID_WIRE_BYTES, EXPECTED_CHECKSUM);
        assert_eq!(footer.as_bytes(), &expected);
    }

    // Test: Recalculate a parsed footer containing a stale checksum, then alter
    //       its saved-state byte and the last reserved byte.
    // Expected: The stored checksum is excluded, but both metadata changes are
    //           included; recalculation does not mutate the on-disk bytes.
    #[test]
    fn checksum_excludes_itself_but_includes_entire_footer() {
        let mut bytes =
            fixed_footer_bytes(TEST_DISK_SIZE, &TEST_GUID_WIRE_BYTES, EXPECTED_CHECKSUM);
        bytes[CHECKSUM_OFFSET..CHECKSUM_OFFSET + 4].copy_from_slice(&STALE_CHECKSUM.to_be_bytes());
        let footer = VhdFooter::read_from_bytes(&bytes).unwrap();
        assert_eq!(footer.compute_checksum(), EXPECTED_CHECKSUM);
        assert_eq!(footer.as_bytes(), &bytes);
        bytes[SAVED_STATE_OFFSET] = SAVED_STATE_ENABLED;
        bytes[LAST_RESERVED_OFFSET] = RESERVED_SENTINEL;
        let footer = VhdFooter::read_from_bytes(&bytes).unwrap();
        assert_eq!(footer.compute_checksum(), MUTATED_CHECKSUM);
        assert_eq!(footer.as_bytes(), &bytes);
    }
}
