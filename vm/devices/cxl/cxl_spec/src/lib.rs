// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CXL specification constants and register definitions.

#![no_std]
#![forbid(unsafe_code)]

pub mod component_registers;
pub mod pci_registers;

use bitfield_struct::bitfield;
use inspect::Inspect;

/// CFMWS window restrictions bitfield.
#[bitfield(u16)]
pub struct CfmwsWindowRestrictions {
    /// Bit 0: Device Coherent (HDM-D / HDM-DB when BI is set).
    pub device_coherent: bool,
    /// Bit 1: Host-only Coherent (HDM-H).
    pub host_only_coherent: bool,
    /// Bit 2: Window is configured for volatile memory.
    pub volatile: bool,
    /// Bit 3: Window is configured for persistent memory.
    pub persistent: bool,
    /// Bit 4: Fixed Device Configuration.
    pub fixed_device_configuration: bool,
    /// Bit 5: Back-Invalidate (BI) enabled.
    pub bi: bool,
    #[bits(10)]
    _reserved: u16,
}

impl CfmwsWindowRestrictions {
    /// No restrictions set.
    pub const NONE: Self = Self::new();

    /// Bit 0: Device Coherent (HDM-D / HDM-DB when BI is set).
    pub const DEVICE_COHERENT: Self = Self::new().with_device_coherent(true);
    /// Bit 1: Host-only Coherent (HDM-H).
    pub const HOST_ONLY_COHERENT: Self = Self::new().with_host_only_coherent(true);
    /// Bit 2: Window is configured for volatile memory.
    pub const VOLATILE: Self = Self::new().with_volatile(true);
    /// Bit 3: Window is configured for persistent memory.
    pub const PERSISTENT: Self = Self::new().with_persistent(true);
    /// Bit 4: Fixed Device Configuration.
    pub const FIXED_DEVICE_CONFIGURATION: Self = Self::new().with_fixed_device_configuration(true);
    /// Bit 5: Back-Invalidate (BI) enabled.
    pub const BI: Self = Self::new().with_bi(true);

    /// Mask of all currently defined CFMWS window restriction bits.
    pub const VALID_BITS_MASK: u16 = (1 << 6) - 1;

    /// Returns the raw 16-bit bitmap value.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Creates a restrictions value from a raw 16-bit bitmap.
    ///
    /// Returns `None` when any reserved bit (15:6) is set.
    pub const fn try_from_bits(bits: u16) -> Option<Self> {
        if Self::is_valid_bits(bits) {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns true if `bits` only contains currently defined restriction bits.
    pub const fn is_valid_bits(bits: u16) -> bool {
        (bits & !Self::VALID_BITS_MASK) == 0
    }

    /// True when all bits in `other` are present in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.bits() & other.bits()) == other.bits()
    }
}

impl core::ops::BitOr for CfmwsWindowRestrictions {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.bits() | rhs.bits())
    }
}

impl core::ops::BitOrAssign for CfmwsWindowRestrictions {
    fn bitor_assign(&mut self, rhs: Self) {
        *self = Self(self.bits() | rhs.bits());
    }
}

impl PartialEq for CfmwsWindowRestrictions {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for CfmwsWindowRestrictions {}

/// CFMWS Interleave Ways (IW) encoding values.
pub struct InterleaveWays;

impl InterleaveWays {
    /// 0h = 1-way (no interleaving).
    pub const WAY_1: u8 = 0x0;
    /// 1h = 2-way interleaving.
    pub const WAY_2: u8 = 0x1;
    /// 2h = 4-way interleaving.
    pub const WAY_4: u8 = 0x2;
    /// 3h = 8-way interleaving.
    pub const WAY_8: u8 = 0x3;
    /// 4h = 16-way interleaving (CXL.mem only).
    pub const WAY_16: u8 = 0x4;
    /// 8h = 3-way interleaving (CXL.mem only).
    pub const WAY_3: u8 = 0x8;
    /// 9h = 6-way interleaving (CXL.mem only).
    pub const WAY_6: u8 = 0x9;
    /// Ah = 12-way interleaving (CXL.mem only).
    pub const WAY_12: u8 = 0xA;
}

/// CFMWS Interleave Granularity (IG) encoding values.
pub struct InterleaveGranularity;

impl InterleaveGranularity {
    /// 0h = 256 bytes.
    pub const BYTES_256: u8 = 0x0;
    /// 1h = 512 bytes.
    pub const BYTES_512: u8 = 0x1;
    /// 2h = 1024 bytes (1 KiB).
    pub const BYTES_1024: u8 = 0x2;
    /// 3h = 2048 bytes (2 KiB).
    pub const BYTES_2048: u8 = 0x3;
    /// 4h = 4096 bytes (4 KiB).
    pub const BYTES_4096: u8 = 0x4;
    /// 5h = 8192 bytes (8 KiB).
    pub const BYTES_8192: u8 = 0x5;
    /// 6h = 16384 bytes (16 KiB).
    pub const BYTES_16384: u8 = 0x6;
}

/// CFMWS Interleave Arithmetic encoding values.
pub struct InterleaveArithmetic;

impl InterleaveArithmetic {
    /// 00h = Standard Modulo arithmetic.
    pub const STANDARD_MODULO: u8 = 0x00;
    /// 01h = Modulo arithmetic combined with XOR.
    pub const MODULO_XOR: u8 = 0x01;
}

/// CXL HDM decoder HPA alignment in bytes.
pub const CXL_HPA_ALIGNMENT: u64 = 256 * 1024 * 1024;

/// CXL Host Bridge Component Registers (CHBCR) aperture size in bytes.
pub const CXL_HOST_BRIDGE_COMPONENT_REGISTERS_SIZE_BYTES: u64 = 64 * 1024;

/// CXL Component Registers aperture size in bytes.
pub const CXL_COMPONENT_REGISTERS_SIZE_BYTES: u64 = 64 * 1024;

/// CXL Component Register Range: CXL.io reserved window start.
pub const CXL_COMPONENT_REG_RANGE_CXL_IO_RESERVED_OFFSET: u64 = 0x0000;
/// CXL Component Register Range: CXL.io reserved window size.
pub const CXL_COMPONENT_REG_RANGE_CXL_IO_RESERVED_SIZE_BYTES: u64 = 0x1000;

/// CXL Component Register Range: CXL.cachemem primary range start.
pub const CXL_COMPONENT_REG_RANGE_CACHEMEM_PRIMARY_OFFSET: u64 = 0x1000;
/// CXL Component Register Range: CXL.cachemem primary range size.
pub const CXL_COMPONENT_REG_RANGE_CACHEMEM_PRIMARY_SIZE_BYTES: u64 = 0x1000;

/// CXL Component Register Range: CXL.cachemem extended ranges start.
pub const CXL_COMPONENT_REG_RANGE_CACHEMEM_EXTENDED_OFFSET: u64 = 0x2000;
/// CXL Component Register Range: CXL.cachemem extended ranges size.
pub const CXL_COMPONENT_REG_RANGE_CACHEMEM_EXTENDED_SIZE_BYTES: u64 = 0xC000;

/// CXL Component Register Range: CXL RAB/MUX register block start.
pub const CXL_COMPONENT_REG_RANGE_RAB_MUX_OFFSET: u64 = 0xE000;
/// CXL Component Register Range: CXL RAB/MUX register block size.
pub const CXL_COMPONENT_REG_RANGE_RAB_MUX_SIZE_BYTES: u64 = 0x0400;

/// CXL.cachemem architectural register-directory region size (one 4-KiB page).
pub const CXL_CACHEMEM_REGION_SIZE_BYTES: u64 = 0x1000;

/// Offset of the CXL.cachemem capability-array header within a 4-KiB region.
pub const CXL_CACHEMEM_CAPABILITY_ARRAY_HEADER_OFFSET: u64 = 0x0000;

/// Offset of the first CXL.cachemem capability header entry within a 4-KiB region.
pub const CXL_CACHEMEM_CAPABILITY_ARRAY_FIRST_ENTRY_OFFSET: u64 = 0x0004;

/// Size of one CXL.cachemem capability header entry.
pub const CXL_CACHEMEM_CAPABILITY_ARRAY_ENTRY_SIZE_BYTES: u64 = 4;

/// Maximum `Array_Size` representable in the cachemem capability header.
pub const CXL_CACHEMEM_CAPABILITY_ARRAY_MAX_ENTRIES: usize = u8::MAX as usize;

/// Capability IDs in this inclusive range are disallowed in extended ranges.
pub const CXL_CACHEMEM_EXTENDED_FORBIDDEN_CAPABILITY_ID_MIN: u16 = 0x0001;

/// Capability IDs in this inclusive range are disallowed in extended ranges.
pub const CXL_CACHEMEM_EXTENDED_FORBIDDEN_CAPABILITY_ID_MAX: u16 = 0x000A;

/// CXL cache/mem capability header (offset 0x0 in each 4-KiB cachemem page).
pub struct CxlCacheMemCapabilityHeader;

impl CxlCacheMemCapabilityHeader {
    /// `CXL_Capability_ID` value for the header itself.
    pub const CAPABILITY_ID: u8 = 0x01;

    /// `CXL_Capability_Version` value for this header format.
    pub const CAPABILITY_VERSION: u8 = 0x01;

    /// `CXL_Cache_Mem_Version` value for this implementation.
    pub const CACHE_MEM_VERSION: u8 = 0x01;

    /// Encodes the header dword with the given capability entry count.
    ///
    /// Returns `None` if `array_size` exceeds the 8-bit `Array_Size` field.
    pub fn encode(array_size: usize) -> Option<u32> {
        let array_size = u8::try_from(array_size).ok()?;
        Some(
            u32::from(Self::CAPABILITY_ID)
                | (u32::from(Self::CAPABILITY_VERSION) << 16)
                | (u32::from(Self::CACHE_MEM_VERSION) << 20)
                | (u32::from(array_size) << 24),
        )
    }
}

/// One cache/mem capability-array entry dword (after the page header).
pub struct CxlCacheMemCapabilityArrayEntry;

impl CxlCacheMemCapabilityArrayEntry {
    /// Encodes one capability entry.
    ///
    /// - `capability_id` maps to bits 15:0
    /// - `capability_version` maps to bits 19:16
    /// - `pointer` is a byte offset in the page and maps as DW offset in bits 31:20
    ///
    /// Returns `None` when `capability_version` exceeds 4 bits, `pointer` is not
    /// dword-aligned, or pointer DW offset exceeds 12 bits.
    pub fn encode(capability_id: u16, capability_version: u8, pointer: u16) -> Option<u32> {
        if capability_version > 0x0f || !pointer.is_multiple_of(4) {
            return None;
        }

        let pointer_dw = u32::from(pointer >> 2);
        if pointer_dw > 0x0fff {
            return None;
        }

        Some(u32::from(capability_id) | (u32::from(capability_version) << 16) | (pointer_dw << 20))
    }
}

/// CXL Component Register Range: trailing reserved window start.
pub const CXL_COMPONENT_REG_RANGE_TRAILING_RESERVED_OFFSET: u64 = 0xE400;
/// CXL Component Register Range: trailing reserved window size.
pub const CXL_COMPONENT_REG_RANGE_TRAILING_RESERVED_SIZE_BYTES: u64 = 0x1C00;

/// CXL component register block type.
///
/// Each type is constrained to a fixed section of the 64-KiB CXL component
/// register aperture.
#[expect(clippy::enum_variant_names)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Inspect)]
pub enum CxlComponentRegisterType {
    /// CXL.cachemem primary register section.
    CacheMemRegister,
    /// CXL.cachemem extended register section.
    CacheMemExtendedRegister,
    /// CXL RAB/MUX register section.
    CxlArbMuxRegister,
}

impl CxlComponentRegisterType {
    /// Register type for the CXL.cachemem primary section.
    pub const CXL_CACHE_MEM_REGISTER: Self = Self::CacheMemRegister;

    /// Register type for the CXL.cachemem extended section.
    pub const CXL_CACHE_MEM_EXTENDED_REGISTER: Self = Self::CacheMemExtendedRegister;

    /// Register type for the CXL RAB/MUX section.
    pub const CXL_ARB_MUX_REGISTER: Self = Self::CxlArbMuxRegister;
}

/// CEDT CHBS structure type.
pub const CEDT_STRUCTURE_TYPE_CHBS: u8 = 0;

/// CEDT CFMWS structure type.
pub const CEDT_STRUCTURE_TYPE_CFMWS: u8 = 1;

#[cfg(test)]
mod tests {
    use test_with_tracing::test;

    use super::CEDT_STRUCTURE_TYPE_CFMWS;
    use super::CEDT_STRUCTURE_TYPE_CHBS;
    use super::CXL_CACHEMEM_CAPABILITY_ARRAY_MAX_ENTRIES;
    use super::CXL_COMPONENT_REG_RANGE_CACHEMEM_EXTENDED_OFFSET;
    use super::CXL_COMPONENT_REG_RANGE_CACHEMEM_EXTENDED_SIZE_BYTES;
    use super::CXL_COMPONENT_REG_RANGE_CACHEMEM_PRIMARY_OFFSET;
    use super::CXL_COMPONENT_REG_RANGE_CACHEMEM_PRIMARY_SIZE_BYTES;
    use super::CXL_COMPONENT_REG_RANGE_CXL_IO_RESERVED_OFFSET;
    use super::CXL_COMPONENT_REG_RANGE_CXL_IO_RESERVED_SIZE_BYTES;
    use super::CXL_COMPONENT_REG_RANGE_RAB_MUX_OFFSET;
    use super::CXL_COMPONENT_REG_RANGE_RAB_MUX_SIZE_BYTES;
    use super::CXL_COMPONENT_REG_RANGE_TRAILING_RESERVED_OFFSET;
    use super::CXL_COMPONENT_REG_RANGE_TRAILING_RESERVED_SIZE_BYTES;
    use super::CXL_COMPONENT_REGISTERS_SIZE_BYTES;
    use super::CfmwsWindowRestrictions;
    use super::CxlCacheMemCapabilityArrayEntry;
    use super::CxlCacheMemCapabilityHeader;
    use super::CxlComponentRegisterType;
    use super::InterleaveArithmetic;
    use super::InterleaveGranularity;
    use super::InterleaveWays;

    // Test: Encode individual CFMWS restriction flags.
    // Expected: Each semantic restriction occupies its assigned ACPI bit.
    #[test]
    fn cfmws_window_restriction_bits() {
        assert_eq!(CfmwsWindowRestrictions::DEVICE_COHERENT.bits(), 1 << 0);
        assert_eq!(CfmwsWindowRestrictions::HOST_ONLY_COHERENT.bits(), 1 << 1);
        assert_eq!(CfmwsWindowRestrictions::VOLATILE.bits(), 1 << 2);
        assert_eq!(CfmwsWindowRestrictions::PERSISTENT.bits(), 1 << 3);
        assert_eq!(
            CfmwsWindowRestrictions::FIXED_DEVICE_CONFIGURATION.bits(),
            1 << 4
        );
        assert_eq!(CfmwsWindowRestrictions::BI.bits(), 1 << 5);
    }

    // Test: Combine coherent, volatile and BI window restrictions.
    // Expected: Requested flags are present without adding persistence.
    #[test]
    fn cfmws_window_restriction_combine_and_contains() {
        let restrictions = CfmwsWindowRestrictions::DEVICE_COHERENT
            | CfmwsWindowRestrictions::VOLATILE
            | CfmwsWindowRestrictions::BI;

        assert!(restrictions.contains(CfmwsWindowRestrictions::DEVICE_COHERENT));
        assert!(restrictions.contains(CfmwsWindowRestrictions::VOLATILE));
        assert!(restrictions.contains(CfmwsWindowRestrictions::BI));
        assert!(!restrictions.contains(CfmwsWindowRestrictions::PERSISTENT));
    }

    // Test: Parse empty, complete and reserved-bit restriction words.
    // Expected: Defined bits are accepted and reserved bits are rejected.
    #[test]
    fn cfmws_window_restriction_from_bits_checks_reserved_bits() {
        assert!(CfmwsWindowRestrictions::try_from_bits(0x003f).is_some());
        assert!(CfmwsWindowRestrictions::try_from_bits(0x0000).is_some());
        assert!(CfmwsWindowRestrictions::try_from_bits(0x0040).is_none());
        assert!(CfmwsWindowRestrictions::try_from_bits(0x8000).is_none());
    }

    // Test: Map CFMWS interleave ways to wire encodings.
    // Expected: Non-power-of-two ways use the separate 8, 9 and 10 codes.
    #[test]
    fn cfmws_interleave_way_encodings() {
        assert_eq!(InterleaveWays::WAY_1, 0x0);
        assert_eq!(InterleaveWays::WAY_2, 0x1);
        assert_eq!(InterleaveWays::WAY_4, 0x2);
        assert_eq!(InterleaveWays::WAY_8, 0x3);
        assert_eq!(InterleaveWays::WAY_16, 0x4);
        assert_eq!(InterleaveWays::WAY_3, 0x8);
        assert_eq!(InterleaveWays::WAY_6, 0x9);
        assert_eq!(InterleaveWays::WAY_12, 0xA);
    }

    // Test: Map CFMWS granularity from 256 bytes through 16 KiB.
    // Expected: Increasing powers of two use codes zero through six.
    #[test]
    fn cfmws_interleave_granularity_encodings() {
        assert_eq!(InterleaveGranularity::BYTES_256, 0x0);
        assert_eq!(InterleaveGranularity::BYTES_512, 0x1);
        assert_eq!(InterleaveGranularity::BYTES_1024, 0x2);
        assert_eq!(InterleaveGranularity::BYTES_2048, 0x3);
        assert_eq!(InterleaveGranularity::BYTES_4096, 0x4);
        assert_eq!(InterleaveGranularity::BYTES_8192, 0x5);
        assert_eq!(InterleaveGranularity::BYTES_16384, 0x6);
    }

    // Test: Identify modulo and XOR interleave arithmetic.
    // Expected: Firmware receives the distinct zero and one codes.
    #[test]
    fn cfmws_interleave_arithmetic_encodings() {
        assert_eq!(InterleaveArithmetic::STANDARD_MODULO, 0x00);
        assert_eq!(InterleaveArithmetic::MODULO_XOR, 0x01);
    }

    // Test: Identify host-bridge and fixed-memory CEDT structures.
    // Expected: Structure dispatch distinguishes type zero from type one.
    #[test]
    fn cedt_structure_type_encodings() {
        assert_eq!(CEDT_STRUCTURE_TYPE_CHBS, 0);
        assert_eq!(CEDT_STRUCTURE_TYPE_CFMWS, 1);
    }

    // Test: Resolve compatibility aliases for component register types.
    // Expected: Aliases retain the same variants as the canonical names.
    #[test]
    fn cxl_component_register_type_aliases() {
        assert_eq!(
            CxlComponentRegisterType::CXL_CACHE_MEM_REGISTER,
            CxlComponentRegisterType::CacheMemRegister
        );
        assert_eq!(
            CxlComponentRegisterType::CXL_CACHE_MEM_EXTENDED_REGISTER,
            CxlComponentRegisterType::CacheMemExtendedRegister
        );
        assert_eq!(
            CxlComponentRegisterType::CXL_ARB_MUX_REGISTER,
            CxlComponentRegisterType::CxlArbMuxRegister
        );
    }

    // Test: Encode a one-entry cache/mem capability array.
    // Expected: The header contains the ID, both versions and entry count.
    #[test]
    fn cxl_cachemem_capability_header_encoding() {
        let encoded = CxlCacheMemCapabilityHeader::encode(1).expect("valid header");
        assert_eq!(encoded, 0x0111_0001);
    }

    // Test: Encode the first unsupported capability-array count.
    // Expected: The count is rejected rather than truncated to eight bits.
    #[test]
    fn cxl_cachemem_capability_header_rejects_large_array_size() {
        assert!(
            CxlCacheMemCapabilityHeader::encode(CXL_CACHEMEM_CAPABILITY_ARRAY_MAX_ENTRIES + 1)
                .is_none()
        );
    }

    // Test: Retain the historical capability-entry encoding example.
    // Expected: Existing encoding stays stable pending the ignored bug fix.
    #[test]
    fn cxl_cachemem_capability_array_entry_encoding() {
        let encoded =
            CxlCacheMemCapabilityArrayEntry::encode(0x20, 1, 0x0008).expect("valid entry");
        assert_eq!(encoded, 0x0021_0020);
    }

    // Test: Supply a version overflow and a misaligned capability pointer.
    // Expected: Both invalid field combinations return no encoded entry.
    #[test]
    fn cxl_cachemem_capability_array_entry_rejects_invalid_fields() {
        assert!(CxlCacheMemCapabilityArrayEntry::encode(0x20, 0x10, 0x0008).is_none());
        assert!(CxlCacheMemCapabilityArrayEntry::encode(0x20, 1, 0x0002).is_none());
    }

    // Test: Map each component-register region within the 64 KiB aperture.
    // Expected: Region starts and lengths match the complete aperture layout.
    #[test]
    fn cxl_component_register_ranges_cover_full_aperture() {
        assert_eq!(CXL_COMPONENT_REG_RANGE_CXL_IO_RESERVED_OFFSET, 0x0000);
        assert_eq!(CXL_COMPONENT_REG_RANGE_CACHEMEM_PRIMARY_OFFSET, 0x1000);
        assert_eq!(CXL_COMPONENT_REG_RANGE_CACHEMEM_EXTENDED_OFFSET, 0x2000);
        assert_eq!(CXL_COMPONENT_REG_RANGE_RAB_MUX_OFFSET, 0xE000);
        assert_eq!(CXL_COMPONENT_REG_RANGE_TRAILING_RESERVED_OFFSET, 0xE400);

        assert_eq!(CXL_COMPONENT_REG_RANGE_CXL_IO_RESERVED_SIZE_BYTES, 0x1000);
        assert_eq!(CXL_COMPONENT_REG_RANGE_CACHEMEM_PRIMARY_SIZE_BYTES, 0x1000);
        assert_eq!(CXL_COMPONENT_REG_RANGE_CACHEMEM_EXTENDED_SIZE_BYTES, 0xC000);
        assert_eq!(CXL_COMPONENT_REG_RANGE_RAB_MUX_SIZE_BYTES, 0x0400);
        assert_eq!(CXL_COMPONENT_REG_RANGE_TRAILING_RESERVED_SIZE_BYTES, 0x1C00);

        let total = CXL_COMPONENT_REG_RANGE_CXL_IO_RESERVED_SIZE_BYTES
            + CXL_COMPONENT_REG_RANGE_CACHEMEM_PRIMARY_SIZE_BYTES
            + CXL_COMPONENT_REG_RANGE_CACHEMEM_EXTENDED_SIZE_BYTES
            + CXL_COMPONENT_REG_RANGE_RAB_MUX_SIZE_BYTES
            + CXL_COMPONENT_REG_RANGE_TRAILING_RESERVED_SIZE_BYTES;
        assert_eq!(total, CXL_COMPONENT_REGISTERS_SIZE_BYTES);
    }

    // Test: Encode every defined HDM decoder count and reject unsupported counts, including native integer limits.
    // Expected: The capability count field represents 1, even counts through 16, then multiples of four through 32; other counts are rejected.
    #[test]
    fn hdm_decoder_count_accepts_only_defined_capability_codes() {
        use crate::component_registers::hdm_decoder::encode_decoder_count;

        let counts = [1, 2, 4, 6, 8, 10, 12, 14, 16, 20, 24, 28, 32];
        for count in 0..=40 {
            let expected = counts.iter().position(|&defined| defined == count);
            assert_eq!(encode_decoder_count(count), expected.map(|code| code as u8));
        }
        assert_eq!(encode_decoder_count(usize::MAX), None);
    }

    // Test: Change HDM global control and capability fields in registers whose neighboring and reserved bits are already set.
    // Expected: Writable control bits occupy bits 0 and 1, and decoder/target/coherency fields do not modify neighboring bits.
    #[test]
    fn hdm_register_fields_preserve_neighboring_and_reserved_bits() {
        use crate::component_registers::hdm_decoder as hdm;

        assert_eq!(hdm::CXL_HDM_DECODER_GLOBAL_CONTROL_WRITABLE_MASK, 3);
        for raw in [0, u32::MAX, 0xa5a5_5a5a] {
            for poison in [false, true] {
                for enable in [false, true] {
                    let control = hdm::CxlHdmDecoderGlobalControlRegister::from(raw)
                        .with_poison_on_decode_error_enable(poison)
                        .with_hdm_decoder_enable(enable);
                    assert_eq!(
                        control.into_bits(),
                        (raw & 0xffff_fffc) | u32::from(poison) | (u32::from(enable) << 1)
                    );
                    assert_eq!(control.poison_on_decode_error_enable(), poison);
                    assert_eq!(control.hdm_decoder_enable(), enable);
                }
            }
            let capability = hdm::CxlHdmDecoderCapabilityRegister::from(raw)
                .with_decoder_count(5)
                .with_target_count(12)
                .with_supported_coherency_modes(2);
            assert_eq!(capability.into_bits(), (raw & !0x0060_00ff) | 0x0040_00c5);
            assert_eq!(capability.decoder_count(), 5);
            assert_eq!(capability.target_count(), 12);
            assert_eq!(capability.supported_coherency_modes(), 2);
        }
    }

    // Test: Decode all raw CFMWS restriction words and combine every pair of valid restriction sets.
    // Expected: Reserved bits are rejected, union/assignment preserve exactly the requested bits, and containment requires every requested bit.
    #[test]
    fn cfmws_restrictions_preserve_complete_set_algebra() {
        for raw in 0..=u16::MAX {
            let parsed = CfmwsWindowRestrictions::try_from_bits(raw);
            assert_eq!(parsed.is_some(), raw < 64);
            assert_eq!(CfmwsWindowRestrictions::is_valid_bits(raw), raw < 64);
            if let Some(restrictions) = parsed {
                assert_eq!(restrictions.bits(), raw);
            }
        }
        for left in 0..64 {
            for right in 0..64 {
                let left_set = CfmwsWindowRestrictions::try_from_bits(left).unwrap();
                let right_set = CfmwsWindowRestrictions::try_from_bits(right).unwrap();
                let union = left_set | right_set;
                let mut assigned = left_set;
                assigned |= right_set;
                assert_eq!(union.bits(), left | right);
                assert_eq!(assigned.bits(), left | right);
                assert_eq!(assigned, union);
                assert_eq!(left_set == right_set, left == right);
                assert_eq!(left_set.contains(right_set), left & right == right);
            }
        }
    }

    // Test: Encode every defined HDM interleave and coherency mode for register consumers.
    // Expected: Granularity and coherency codes are sequential, while 3/6/12-way interleave uses the distinct 8/9/10 codes.
    #[test]
    fn hdm_interleave_and_coherency_wire_codes() {
        use crate::component_registers::hdm_decoder::CxlHdmDecoderInterleaveGranularity as Granularity;
        use crate::component_registers::hdm_decoder::CxlHdmDecoderInterleaveWays as Ways;
        use crate::component_registers::hdm_decoder::CxlHdmSupportedCoherencyModes as Coherency;

        for (mode, expected) in [
            (Granularity::Bytes256, 0),
            (Granularity::Bytes512, 1),
            (Granularity::Bytes1024, 2),
            (Granularity::Bytes2048, 3),
            (Granularity::Bytes4096, 4),
            (Granularity::Bytes8192, 5),
            (Granularity::Bytes16384, 6),
        ] {
            assert_eq!(mode.bits(), expected);
        }
        for (mode, expected) in [
            (Ways::Way1, 0),
            (Ways::Way2, 1),
            (Ways::Way4, 2),
            (Ways::Way8, 3),
            (Ways::Way16, 4),
            (Ways::Way3, 8),
            (Ways::Way6, 9),
            (Ways::Way12, 10),
        ] {
            assert_eq!(mode.bits(), expected);
        }
        for (mode, expected) in [
            (Coherency::Unknown, 0),
            (Coherency::DeviceCoherent, 1),
            (Coherency::HostOnlyCoherent, 2),
            (Coherency::HostOnlyOrDeviceCoherent, 3),
        ] {
            assert_eq!(mode.bits(), expected);
        }
    }

    // Test: Encode DVSEC media/class, interleave, timeouts, cache units and locator identifiers using their defined wire values.
    // Expected: Each semantic value produces its specified code, including CDAT, different timeout scales and vendor-specific locator code 255.
    #[test]
    fn dvsec_semantic_values_preserve_wire_encodings() {
        use crate::pci_registers::cxl_device_dvsec::CxlDeviceDvsecCacheSizeUnit as Cache;
        use crate::pci_registers::cxl_device_dvsec::CxlDeviceDvsecDesiredInterleave as Interleave;
        use crate::pci_registers::cxl_device_dvsec::CxlDeviceDvsecMediaType as Media;
        use crate::pci_registers::cxl_device_dvsec::CxlDeviceDvsecMemoryActiveTimeout as Active;
        use crate::pci_registers::cxl_device_dvsec::CxlDeviceDvsecMemoryClass as Class;
        use crate::pci_registers::cxl_device_dvsec::CxlDeviceDvsecResetTimeout as Reset;
        use crate::pci_registers::register_locator_dvsec::CxlRegisterLocatorRegisterBir as Bir;
        use crate::pci_registers::register_locator_dvsec::CxlRegisterLocatorRegisterBlockIdentifier as Block;

        for (actual, expected) in [
            (Media::VolatileMemory.bits(), 0),
            (Media::NonVolatileMemory.bits(), 1),
            (Media::Cdat.bits(), 2),
            (Class::Memory.bits(), 0),
            (Class::Storage.bits(), 1),
            (Class::Cdat.bits(), 2),
            (Interleave::NoInterleave.bits(), 0),
            (Interleave::Granularity256Bytes.bits(), 1),
            (Interleave::Interleave4Kb.bits(), 2),
            (Interleave::Bytes512.bits(), 3),
            (Interleave::Bytes1024.bits(), 4),
            (Interleave::Bytes2048.bits(), 5),
            (Interleave::Bytes8192.bits(), 6),
            (Interleave::Bytes16384.bits(), 7),
            (Active::Seconds1.bits(), 0),
            (Active::Seconds4.bits(), 1),
            (Active::Seconds16.bits(), 2),
            (Active::Seconds64.bits(), 3),
            (Active::Seconds256.bits(), 4),
            (Reset::Milliseconds10.bits(), 0),
            (Reset::Milliseconds100.bits(), 1),
            (Reset::Seconds1.bits(), 2),
            (Reset::Seconds10.bits(), 3),
            (Reset::Seconds100.bits(), 4),
            (Cache::NotReported.bits(), 0),
            (Cache::Kib64.bits(), 1),
            (Cache::Mib1.bits(), 2),
            (Bir::BAR_10H.bits(), 0),
            (Bir::BAR_14H.bits(), 1),
            (Bir::BAR_18H.bits(), 2),
            (Bir::BAR_1CH.bits(), 3),
            (Bir::BAR_20H.bits(), 4),
            (Bir::BAR_24H.bits(), 5),
            (Block::EMPTY.bits(), 0),
            (Block::COMPONENT_REGISTERS.bits(), 1),
            (Block::BAR_VIRTUALIZATION_ACL_REGISTERS.bits(), 2),
            (Block::CXL_DEVICE_REGISTERS.bits(), 3),
            (Block::CPMU_REGISTERS.bits(), 4),
            (Block::CHMU_REGISTERS.bits(), 5),
            (Block::DESIGNATED_VENDOR_SPECIFIC.bits(), 255),
        ] {
            assert_eq!(actual, expected);
        }
    }

    // Test: Encode cache/mem capability pointers for consumers that add the extracted 12-bit field directly to the register-block base.
    // Expected: The field retains the byte offset rather than dividing it by four, with the capability ID and version unchanged.
    // IGNORED: Historical pointer-offset defect; retained without changing production.
    #[test]
    #[ignore = "product bug: cache/mem capability pointer encodes one quarter of the byte offset"]
    fn cachemem_pointer_is_a_byte_offset_for_register_consumers() {
        for (pointer, expected) in [
            (0x0000, 0x0003_0005),
            (0x0080, 0x0803_0005),
            (0x0400, 0x4003_0005),
            (0x0ffc, 0xffc3_0005),
        ] {
            let encoded = CxlCacheMemCapabilityArrayEntry::encode(5, 3, pointer).unwrap();
            assert_eq!(encoded, expected);
            assert_eq!(encoded >> 20, u32::from(pointer));
        }
    }

    // Test: Encode empty and full capability arrays and oversized host counts.
    // Expected: The eight-bit count never wraps or changes the version fields.
    #[test]
    fn capability_header_count_boundaries() {
        for (count, wire) in [(0, 0x0011_0001), (255, 0xff11_0001)] {
            assert_eq!(CxlCacheMemCapabilityHeader::encode(count), Some(wire));
        }
        for count in [256, 257, 65536, usize::MAX] {
            assert_eq!(CxlCacheMemCapabilityHeader::encode(count), None);
        }
    }

    // Test: Supply reserved capability versions and misaligned byte pointers.
    // Expected: Invalid fields are rejected even with maximal capability IDs.
    #[test]
    fn capability_entry_rejects_reserved_versions_and_misalignment() {
        for version in [16, 17, 127, 255] {
            assert_eq!(
                CxlCacheMemCapabilityArrayEntry::encode(u16::MAX, version, 0),
                None
            );
        }
        for pointer in [1, 2, 3, 0x7f, 0x81, 0xfffd, 0xfffe, 0xffff] {
            assert_eq!(
                CxlCacheMemCapabilityArrayEntry::encode(u16::MAX, 15, pointer),
                None
            );
        }
    }

    // Test: Decode an HDM control word and change writable fields in place.
    // Expected: Status and reserved bits survive; only the declared fields move.
    #[test]
    fn hdm_control_preserves_status_and_reserved_bits() {
        use crate::component_registers::hdm_decoder as hdm;

        let control = hdm::CxlHdmDecoderControlRegister::from(0xfa98_dcba);
        assert_eq!(control.interleave_granularity(), 10);
        assert_eq!(control.interleave_ways(), 11);
        assert!(!control.lock_on_commit());
        assert!(!control.commit());
        assert!(control.committed());
        assert!(control.error_not_committed());
        assert!(control.target_range_type());
        assert!(!control.bi());
        assert!(control.uio());
        assert_eq!(control.upstream_interleave_granularity(), 8);
        assert_eq!(control.upstream_interleave_ways(), 9);
        assert_eq!(control.interleave_set_position(), 10);
        assert_eq!(
            control
                .with_interleave_granularity(1)
                .with_interleave_ways(2)
                .with_lock_on_commit(true)
                .with_commit(true)
                .with_target_range_type(false)
                .with_bi(true)
                .with_uio(false)
                .with_upstream_interleave_granularity(3)
                .with_upstream_interleave_ways(4)
                .with_interleave_set_position(5)
                .into_bits(),
            0xf543_af21
        );
        assert_eq!(hdm::CXL_HDM_DECODER_CONTROL_WRITABLE_MASK, 0x0fff_73ff);
    }

    // Test: Change HDM base, size and skip nibbles around reserved low bits.
    // Expected: 256 MiB address granularity preserves all lower 28 bits.
    #[test]
    fn hdm_address_nibbles_preserve_alignment_bits() {
        use crate::component_registers::hdm_decoder as hdm;

        for value in [0, 1, 8, 15] {
            let base =
                hdm::CxlHdmDecoderBaseLowRegister::from(0x5abc_def0).with_memory_base_low(value);
            let size =
                hdm::CxlHdmDecoderSizeLowRegister::from(0x5abc_def0).with_memory_size_low(value);
            let skip =
                hdm::CxlHdmDecoderDpaSkipLowRegister::from(0x5abc_def0).with_dpa_skip_low(value);
            let expected = 0x0abc_def0 | (u32::from(value) << 28);
            assert_eq!(base.into_bits(), expected);
            assert_eq!(size.into_bits(), expected);
            assert_eq!(skip.into_bits(), expected);
            assert_eq!(base.memory_base_low(), value);
            assert_eq!(size.memory_size_low(), value);
            assert_eq!(skip.dpa_skip_low(), value);
        }
    }

    // Test: Decode device enable/status words and update cache controls.
    // Expected: I/O enable and reserved bits are not in the writable mask.
    #[test]
    fn device_dvsec_control_and_status_wire_layout() {
        use crate::pci_registers::cxl_device_dvsec as dev;

        let control = dev::CxlDeviceDvsecControl::from(0xa002)
            .with_cache_enable(true)
            .with_mem_enable(true)
            .with_cache_sf_coverage(21)
            .with_cache_sf_granularity(5)
            .with_cache_clean_eviction(true)
            .with_direct_p2p_mem_enable(true)
            .with_viral_enable(true);
        assert_eq!(control.into_bits(), 0xfdaf);
        assert!(control.io_enable());
        assert_eq!(control.cache_sf_coverage(), 21);
        assert_eq!(control.cache_sf_granularity(), 5);
        assert_eq!(dev::CXL_DEVICE_DVSEC_CONTROL_WRITABLE_MASK, 0x5ffd);
        assert_eq!(dev::CXL_DEVICE_DVSEC_CONTROL2_WRITABLE_MASK, 0x003f);
        assert_eq!(dev::CXL_DEVICE_DVSEC_STATUS_RW1C_MASK, 0x4000);
        assert_eq!(dev::CXL_DEVICE_DVSEC_STATUS2_RW1C_MASK, 0x0008);
        let status = dev::CxlDeviceDvsecStatus2::from(0x800d);
        assert!(status.cache_invalid());
        assert!(!status.cxl_reset_complete());
        assert!(status.cxl_reset_error());
        assert!(status.volatile_hdm_preservation_error());
        assert!(status.power_management_initialization_complete());
    }

    // Test: Decode a range size with independent size and media metadata.
    // Expected: Changing the address nibble preserves timing and media flags.
    #[test]
    fn device_range_size_preserves_media_metadata() {
        use crate::pci_registers::cxl_device_dvsec as dev;

        let size = dev::CxlDeviceDvsecRangeSizeLow::from(0xa5a1_877b);
        assert!(size.memory_info_valid());
        assert!(size.memory_active());
        assert_eq!(size.media_type(), 6);
        assert_eq!(size.memory_class(), 3);
        assert_eq!(size.desired_interleave(), 7);
        assert_eq!(size.memory_active_timeout(), 4);
        assert!(size.memory_active_degraded());
        assert_eq!(size.memory_size_low(), 10);
        assert_eq!(size.with_memory_size_low(15).into_bits(), 0xf5a1_877b);
        assert_eq!(
            dev::CxlDeviceDvsecRangeBaseLow::from(0xa5a1_877b)
                .with_memory_base_low(0)
                .into_bits(),
            0x05a1_877b
        );
    }

    // Test: Decode alternate memory windows and program an RCRB address.
    // Expected: Window low nibbles and RCRB alignment bits remain untouched.
    #[test]
    fn port_memory_windows_and_rcrb_preserve_reserved_bits() {
        use crate::pci_registers::cxl_port_dvsec as port;

        let base = port::CxlPortDvsecAltMemoryBase::from(0x123a);
        let limit = port::CxlPortDvsecAltMemoryLimit::from(0xfedb);
        assert_eq!(base.alt_mem_base(), 0x123);
        assert_eq!(limit.alt_mem_limit(), 0xfed);
        assert_eq!(base.with_alt_mem_base(0xfff).into_bits(), 0xfffa);
        assert_eq!(limit.with_alt_mem_limit(0).into_bits(), 0x000b);
        let prefetch = port::CxlPortDvsecAltPrefetchableMemoryBase::from(0x456c);
        let prefetch_limit = port::CxlPortDvsecAltPrefetchableMemoryLimit::from(0xabcd);
        assert_eq!(prefetch.alt_prefetch_mem_base(), 0x456);
        assert_eq!(prefetch_limit.alt_prefetch_mem_limit(), 0xabc);
        assert_eq!(prefetch.with_alt_prefetch_mem_base(0).into_bits(), 0x000c);
        assert_eq!(
            prefetch_limit
                .with_alt_prefetch_mem_limit(0xfff)
                .into_bits(),
            0xfffd
        );
        let rcrb = port::CxlPortDvsecRcrbBase::from(0x1234_5678);
        assert_eq!(rcrb.cxl_rcrb_base_address_low(), 0x91a2);
        assert_eq!(
            rcrb.with_cxl_rcrb_enable(true)
                .with_cxl_rcrb_base_address_low(0x7ffff)
                .into_bits(),
            0xffff_f679
        );
        assert_eq!(
            port::CXL_PORT_DVSEC_CXL_RCRB_BASE_WRITABLE_MASK,
            0xffff_e001
        );
    }

    // Test: Decode flex-bus link negotiation, errors and training data.
    // Expected: Error-clear bits exclude negotiated mode and throttle status.
    #[test]
    fn flex_bus_negotiation_and_training_wire_layout() {
        use crate::pci_registers::flex_bus_port_dvsec as flex;

        let status = flex::CxlFlexBusPortDvsecStatus::from(0xa185);
        assert!(status.cache_enabled());
        assert!(!status.io_enabled());
        assert!(status.mem_enabled());
        assert!(status.even_half_failed());
        assert!(status.cxl_correctable_protocol_id_framing_error());
        assert!(status.cxl_latency_optimized_256b_flit_enabled());
        assert!(!status.cxl_pbr_flit_enabled());
        assert!(status.cxl_io_throttle_required_at_64gt());
        assert_eq!(flex::CXL_FLEX_BUS_PORT_DVSEC_STATUS_RW1CS_MASK, 0x1f80);
        assert_eq!(flex::CXL_FLEX_BUS_PORT_DVSEC_CONTROL_WRITABLE_MASK, 0x63e5);
        let training = flex::CxlFlexBusPortDvsecReceivedModifiedTsDataPhase1::from(0xab12_3456);
        assert_eq!(training.received_flex_bus_data_phase1(), 0x12_3456);
        assert_eq!(
            training
                .with_received_flex_bus_data_phase1(0xff_ffff)
                .into_bits(),
            0xabff_ffff
        );
    }

    // Test: Decode and update a register locator containing a high BAR offset.
    // Expected: BAR, block ID and offset retain their independent wire fields.
    #[test]
    fn register_locator_preserves_bar_and_high_offset_fields() {
        use crate::pci_registers::register_locator_dvsec::CxlRegisterLocatorDvsecRegisterOffsetLow;

        let locator = CxlRegisterLocatorDvsecRegisterOffsetLow::from(0xabcd_fffd);
        assert_eq!(locator.register_bir(), 5);
        assert_eq!(locator.register_block_identifier(), 255);
        assert_eq!(locator.register_block_offset_low(), 0xabcd);
        assert_eq!(
            locator
                .with_register_bir(0)
                .with_register_block_identifier(1)
                .with_register_block_offset_low(0xffff)
                .into_bits(),
            0xffff_01f8
        );
    }

    // Test: Decode HDM capability flags around the reserved capability bits.
    // Expected: Decoder counts, NXM and coherency occupy independent fields.
    #[test]
    fn hdm_capability_flags_decode_independently() {
        use crate::component_registers::hdm_decoder::CxlHdmDecoderCapabilityRegister;

        let capability = CxlHdmDecoderCapabilityRegister::from(0xffda_d5c5);
        assert_eq!(capability.decoder_count(), 5);
        assert_eq!(capability.target_count(), 12);
        assert!(capability.a11to8_interleave_capable());
        assert!(!capability.a14to12_interleave_capable());
        assert!(capability.poison_on_decode_error_capable());
        assert!(!capability.interleave_3_6_12_way_capable());
        assert!(capability.interleave_16_way_capable());
        assert!(!capability.uio_capable());
        assert_eq!(capability.uio_capable_decoder_count(), 10);
        assert!(capability.mem_data_nxm_capable());
        assert_eq!(capability.supported_coherency_modes(), 2);
    }

    // Test: Decode device capability, cache sizing and reset-related words.
    // Expected: Adjacent flags and reserved bits do not alias size or timeout.
    #[test]
    fn device_capabilities_and_reset_fields_decode_independently() {
        use crate::pci_registers::cxl_device_dvsec as dev;

        let capability = dev::CxlDeviceDvsecCapability::from(0xa5ad);
        assert!(capability.cache_capable());
        assert!(!capability.io_capable());
        assert!(capability.mem_capable());
        assert!(capability.mem_hwinit_mode());
        assert_eq!(capability.hdm_count(), 2);
        assert!(!capability.cache_writeback_and_invalidate_capable());
        assert!(capability.cxl_reset_capable());
        assert_eq!(capability.cxl_reset_timeout(), 5);
        assert!(!capability.cxl_reset_mem_clr_capable());
        assert!(!capability.tsp_capable());
        assert!(capability.multiple_logical_device());
        assert!(!capability.viral_capable());
        assert!(capability.pm_init_completion_reporting_capable());
        let cache = dev::CxlDeviceDvsecCapability2::from(0xabd2);
        assert_eq!(cache.cache_size_unit(), 2);
        assert_eq!(cache.fallback_capability(), 1);
        assert!(cache.modified_completion_capable());
        assert!(cache.no_clean_writeback());
        assert_eq!(cache.cache_size(), 0xab);
        let reset = dev::CxlDeviceDvsecControl2::from(0xffd5);
        assert!(reset.disable_caching());
        assert!(!reset.initiate_cache_writeback_and_invalidation());
        assert!(reset.initiate_cxl_reset());
        assert!(!reset.cxl_reset_mem_clr_enable());
        assert!(reset.desired_volatile_hdm_state_after_hot_reset_configurable());
        assert!(!reset.modified_completion_enable());
        assert_eq!(reset.with_initiate_cxl_reset(false).into_bits(), 0xffd1);
        let capability3 = dev::CxlDeviceDvsecCapability3::from(0xfff5);
        assert!(capability3.default_volatile_hdm_state_after_cold_reset());
        assert!(!capability3.default_volatile_hdm_state_after_warm_reset());
        assert!(capability3.default_volatile_hdm_state_after_hot_reset());
        assert!(!capability3.volatile_hdm_state_after_hot_reset_configurability());
        assert!(capability3.direct_p2p_mem_capable());
        assert_eq!(
            dev::CxlDeviceDvsecLock::from(0xfffe)
                .with_config_lock(true)
                .into_bits(),
            0xffff
        );
        assert!(dev::CxlDeviceDvsecStatus::from(0x4000).viral_status());
        assert!(!dev::CxlDeviceDvsecStatus::from(0xbfff).viral_status());
    }

    // Test: Set alternate routing controls next to reserved and status bits.
    // Expected: Control changes preserve reserved bits and status stays distinct.
    #[test]
    fn port_routing_controls_preserve_reserved_bits() {
        use crate::pci_registers::cxl_port_dvsec as port;

        let control = port::CxlPortDvsecControl::from(0xbfe0)
            .with_unmask_sbr(true)
            .with_unmask_link_disable(false)
            .with_alt_memory_and_id_space_enable(true)
            .with_alt_bme(false)
            .with_uio_to_hdm_enable(true)
            .with_viral_enable(true);
        assert_eq!(control.into_bits(), 0xfff5);
        assert_eq!(port::CXL_PORT_DVSEC_CONTROL_WRITABLE_MASK, 0x401f);
        let status = port::CxlPortDvsecStatus::from(0xbfff);
        assert!(status.port_power_management_initialization_complete());
        assert!(!status.viral_status());
        assert_eq!(status.with_viral_status(true).into_bits(), 0xffff);
        assert_eq!(port::CXL_PORT_DVSEC_STATUS_RW1C_MASK, 0x4000);
    }

    // Test: Decode flex-bus capability and update negotiated-mode controls.
    // Expected: Flit, retimer and NOP fields retain their documented positions.
    #[test]
    fn flex_bus_capability_and_control_preserve_reserved_fields() {
        use crate::pci_registers::flex_bus_port_dvsec as flex;

        let capability = flex::CxlFlexBusPortDvsecCapability::from(0xbfa5);
        assert!(capability.cache_capable());
        assert!(!capability.io_capable());
        assert!(capability.mem_capable());
        assert!(capability.cxl_68b_flit_and_vh_capable());
        assert!(!capability.cxl_multi_logical_device_capable());
        assert!(capability.cxl_latency_optimized_256b_flit_capable());
        assert!(!capability.cxl_pbr_flit_capable());
        let control = flex::CxlFlexBusPortDvsecControl::from(0x9c1a)
            .with_cache_enable(true)
            .with_mem_enable(true)
            .with_cxl_68b_flit_and_vh_enable(true)
            .with_cxl_multi_logical_device_enable(true)
            .with_disable_rcd_training(true)
            .with_retimer1_present(true)
            .with_retimer2_present(true)
            .with_cxl_latency_optimized_256b_flit_enable(true)
            .with_cxl_pbr_flit_enable(true);
        assert_eq!(control.into_bits(), 0xffff);
        assert_eq!(
            flex::CxlFlexBusPortDvsecCapability2::from(0xffff_fffd)
                .with_streamlined_port(true)
                .into_bits(),
            0xffff_ffff
        );
        assert_eq!(
            flex::CxlFlexBusPortDvsecControl2::from(0xffff_fffe)
                .with_nop_hint_enable(true)
                .into_bits(),
            0xffff_ffff
        );
        let status = flex::CxlFlexBusPortDvsecStatus2::from(0xffff_fffe);
        assert_eq!(status.nop_hint_info(), 2);
        assert!(status.streamlined_port());
        assert_eq!(status.with_nop_hint_info(1).into_bits(), 0xffff_fffd);
    }
}
