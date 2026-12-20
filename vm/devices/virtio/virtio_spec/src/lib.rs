// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![forbid(unsafe_code)]

//! Types and constants defined by the virtio specification.
//!
//! Reference: <https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html>

#![expect(missing_docs)]

pub mod blk;
pub mod fs;
pub mod mem;

use bitfield_struct::bitfield;
use inspect::Inspect;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

pub use packed_nums::*;

#[expect(non_camel_case_types)]
mod packed_nums {
    pub type u16_le = zerocopy::U16<zerocopy::LittleEndian>;
    pub type u32_le = zerocopy::U32<zerocopy::LittleEndian>;
    pub type u64_le = zerocopy::U64<zerocopy::LittleEndian>;
}

#[derive(Inspect)]
#[bitfield(u64)]
pub struct VirtioDeviceFeatures {
    // Bank 0 (bits 0-31)
    #[bits(24)]
    pub device_specific_low: u32,
    #[bits(4)]
    _reserved1: u8,
    pub ring_indirect_desc: bool, // VIRTIO_F_INDIRECT_DESC (bit 28)
    pub ring_event_idx: bool,     // VIRTIO_F_EVENT_IDX (bit 29)
    pub vhost_user_protocol_features: bool, // VHOST_USER_F_PROTOCOL_FEATURES (bit 30)
    _reserved2: bool,
    // Bank 1 (bits 32-63)
    pub version_1: bool,         // VIRTIO_F_VERSION_1 (bit 32)
    pub access_platform: bool,   // VIRTIO_F_ACCESS_PLATFORM (bit 33)
    pub ring_packed: bool,       // VIRTIO_F_RING_PACKED (bit 34)
    pub in_order: bool,          // VIRTIO_F_IN_ORDER (bit 35)
    pub order_platform: bool,    // VIRTIO_F_ORDER_PLATFORM (bit 36)
    pub sriov: bool,             // VIRTIO_F_SR_IOV (bit 37)
    pub notification_data: bool, // VIRTIO_F_NOTIFICATION_DATA (bit 38)
    pub notif_config_data: bool, // VIRTIO_F_NOTIF_CONFIG_DATA (bit 39)
    pub ring_reset: bool,        // VIRTIO_F_RING_RESET (bit 40)
    pub admin_vq: bool,          // VIRTIO_F_ADMIN_VQ (bit 41)
    pub device_specific_bit_42: bool,
    pub suspend: bool, // VIRTIO_F_SUSPEND (bit 43)
    #[bits(7)]
    _reserved3: u8,
    #[bits(13)]
    pub device_specific_high: u16,
}

impl VirtioDeviceFeatures {
    /// Get a 32-bit bank by index (0 = low, 1 = high) for transport register
    /// reads. Returns 0 for out-of-range indices.
    pub fn bank(&self, index: usize) -> u32 {
        match index {
            0 => self.into_bits() as u32,
            1 => (self.into_bits() >> 32) as u32,
            _ => 0,
        }
    }

    /// Set a 32-bit bank by index for transport register writes.
    pub fn set_bank(&mut self, index: usize, val: u32) {
        let bits = self.into_bits();
        *self = Self::from_bits(match index {
            0 => (bits & !0xFFFF_FFFF) | val as u64,
            1 => (bits & 0xFFFF_FFFF) | (val as u64) << 32,
            _ => return,
        });
    }

    /// Builder method to set a 32-bit bank by index.
    pub fn with_bank(mut self, index: usize, val: u32) -> Self {
        self.set_bank(index, val);
        self
    }
}

#[bitfield(u8)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes, Inspect)]
pub struct VirtioDeviceStatus {
    pub acknowledge: bool,
    pub driver: bool,
    pub driver_ok: bool,
    pub features_ok: bool,
    pub suspend: bool,
    _reserved1: bool,
    pub device_needs_reset: bool,
    pub failed: bool,
}

impl VirtioDeviceStatus {
    pub fn as_u32(&self) -> u32 {
        self.into_bits() as u32
    }
}

open_enum::open_enum! {
    /// Virtio device type IDs as defined by the virtio specification.
    ///
    /// Reference: <https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html> §5
    #[derive(Default)]
    pub enum VirtioDeviceType: u16 {
        INVALID = 0,
        NET = 1,
        BLK = 2,
        CONSOLE = 3,
        RNG = 4,
        P9 = 9,
        RTC = 17,
        VSOCK = 19,
        MEM = 24,
        FS = 26,
        PMEM = 27,
    }
}

// ACPI interrupt status flags
pub const VIRTIO_MMIO_INTERRUPT_STATUS_USED_BUFFER: u32 = 1;
pub const VIRTIO_MMIO_INTERRUPT_STATUS_CONFIG_CHANGE: u32 = 2;

/// Virtio over PCI specific constants
pub mod pci {
    use open_enum::open_enum;

    open_enum! {
        /// Virtio PCI capability config type.
        pub enum VirtioPciCapType: u8 {
            COMMON_CFG = 1,
            NOTIFY_CFG = 2,
            ISR_CFG = 3,
            DEVICE_CFG = 4,
            PCI_CFG = 5,
            SHARED_MEMORY_CFG = 8,
        }
    }

    pub const VIRTIO_VENDOR_ID: u16 = 0x1af4;
    pub const VIRTIO_PCI_DEVICE_ID_BASE: u16 = 0x1040;

    open_enum! {
        /// Byte offsets within the `virtio_pci_common_cfg` structure,
        /// accessed at u32-aligned boundaries.
        pub enum VirtioPciCommonCfg: u16 {
            DEVICE_FEATURE_SELECT = 0,
            DEVICE_FEATURE = 4,
            DRIVER_FEATURE_SELECT = 8,
            DRIVER_FEATURE = 12,
            MSIX_CONFIG = 16,
            DEVICE_STATUS = 20,
            QUEUE_SIZE = 24,
            QUEUE_ENABLE = 28,
            QUEUE_DESC_LO = 32,
            QUEUE_DESC_HI = 36,
            QUEUE_AVAIL_LO = 40,
            QUEUE_AVAIL_HI = 44,
            QUEUE_USED_LO = 48,
            QUEUE_USED_HI = 52,
        }
    }

    /// Total size of the common configuration structure.
    pub const VIRTIO_PCI_COMMON_CFG_SIZE: u16 = 56;
}

/// Virtio over MMIO register offsets (virtio spec section 4.2.2)
pub mod mmio {
    use open_enum::open_enum;

    open_enum! {
        /// MMIO register offsets for virtio MMIO transport.
        pub enum VirtioMmioRegister: u16 {
            MAGIC_VALUE = 0x000,
            VERSION = 0x004,
            DEVICE_ID = 0x008,
            VENDOR_ID = 0x00c,
            DEVICE_FEATURES = 0x010,
            DEVICE_FEATURES_SEL = 0x014,
            DRIVER_FEATURES = 0x020,
            DRIVER_FEATURES_SEL = 0x024,
            QUEUE_SEL = 0x030,
            QUEUE_NUM_MAX = 0x034,
            QUEUE_NUM = 0x038,
            QUEUE_READY = 0x044,
            QUEUE_NOTIFY = 0x050,
            INTERRUPT_STATUS = 0x060,
            INTERRUPT_ACK = 0x064,
            STATUS = 0x070,
            QUEUE_DESC_LOW = 0x080,
            QUEUE_DESC_HIGH = 0x084,
            QUEUE_AVAIL_LOW = 0x090,
            QUEUE_AVAIL_HIGH = 0x094,
            QUEUE_USED_LOW = 0x0a0,
            QUEUE_USED_HIGH = 0x0a4,
            CONFIG_GENERATION = 0x0fc,
            CONFIG = 0x100,
        }
    }
}

/// Virtio queue definitions.
pub mod queue {
    use super::u16_le;
    use super::u32_le;
    use super::u64_le;
    use bitfield_struct::bitfield;
    use inspect::Inspect;

    use zerocopy::FromBytes;
    use zerocopy::Immutable;
    use zerocopy::IntoBytes;
    use zerocopy::KnownLayout;

    #[repr(C)]
    #[derive(Debug, Copy, Clone, IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub struct SplitDescriptor {
        pub address: u64_le,
        pub length: u32_le,
        pub flags_raw: u16_le,
        pub next: u16_le,
    }

    impl SplitDescriptor {
        pub fn flags(&self) -> DescriptorFlags {
            self.flags_raw.get().into()
        }
    }

    #[bitfield(u16)]
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub struct DescriptorFlags {
        pub next: bool,
        pub write: bool,
        pub indirect: bool,
        #[bits(4)]
        _reserved: u16,
        pub available: bool,
        #[bits(7)]
        _reserved2: u16,
        pub used: bool,
    }

    /*
    struct virtq_avail {
        le16 flags;
        le16 idx;
        le16 ring[ /* Queue Size */ ];
        le16 used_event;
    }
    */
    pub const AVAIL_OFFSET_FLAGS: u64 = 0;
    pub const AVAIL_OFFSET_IDX: u64 = 2;
    pub const AVAIL_OFFSET_RING: u64 = 4;
    pub const AVAIL_ELEMENT_SIZE: u64 = size_of::<u16>() as u64;

    #[derive(Inspect)]
    #[bitfield(u16)]
    pub struct AvailableFlags {
        pub no_interrupt: bool,
        #[bits(15)]
        _reserved: u16,
    }

    /*
    struct virtq_used {
        le16 flags;
        le16 idx;
        struct virtq_used_elem ring[ /* Queue Size */];
        le16 avail_event;
    };
    */
    pub const USED_OFFSET_FLAGS: u64 = 0;
    pub const USED_OFFSET_IDX: u64 = 2;
    pub const USED_OFFSET_RING: u64 = 4;
    pub const USED_ELEMENT_SIZE: u64 = size_of::<UsedElement>() as u64;

    #[repr(C)]
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub struct UsedElement {
        pub id: u32_le,
        pub len: u32_le,
    }

    #[bitfield(u16)]
    pub struct UsedFlags {
        pub no_notify: bool,
        #[bits(15)]
        _reserved: u16,
    }

    #[repr(C)]
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub struct PackedDescriptor {
        pub address: u64_le,
        pub length: u32_le,
        pub buffer_id: u16_le,
        pub flags_raw: u16_le,
    }

    impl PackedDescriptor {
        pub fn new() -> Self {
            Self {
                address: u64_le::new(0),
                length: u32_le::new(0),
                buffer_id: u16_le::new(0),
                flags_raw: u16_le::new(0),
            }
        }

        pub fn with_buffer_id(mut self, buffer_id: u16) -> Self {
            self.buffer_id = u16_le::new(buffer_id);
            self
        }

        pub fn with_length(mut self, length: u32) -> Self {
            self.length = u32_le::new(length);
            self
        }

        pub fn with_flags(mut self, flags: DescriptorFlags) -> Self {
            self.flags_raw = u16_le::new(flags.into_bits());
            self
        }

        pub fn flags(&self) -> DescriptorFlags {
            self.flags_raw.get().into()
        }
    }

    /// Flags controlling event (interrupt/notification) suppression for packed
    /// virtqueues.
    ///
    /// Reference: virtio spec §2.8.10, "Event Suppression Structure Layout".
    #[derive(Debug, PartialEq, Eq, Inspect)]
    #[repr(u8)]
    pub enum EventSuppressionFlags {
        /// `RING_EVENT_FLAGS_ENABLE` (0x0) — events are enabled; the device/driver
        /// should generate events (interrupts or notifications) normally.
        Enabled = 0,
        /// `RING_EVENT_FLAGS_DISABLE` (0x1) — events are disabled; the
        /// device/driver should not generate any events.
        Disabled = 1,
        /// `RING_EVENT_FLAGS_DESC` (0x2) — enable events only when a specific
        /// descriptor index (with matching wrap counter) is reached, as
        /// specified by the `offset` and `wrap` fields of the
        /// [`PackedEventSuppression`] structure.
        DescriptorIndex = 2,
        /// Reserved value (0x3). Treated as "events enabled" by this
        /// implementation for forward compatibility.
        Reserved = 3,
    }
    impl EventSuppressionFlags {
        const fn into_bits(self) -> u8 {
            self as _
        }
        const fn from_bits(value: u8) -> Self {
            match value {
                0 => Self::Enabled,
                1 => Self::Disabled,
                2 => Self::DescriptorIndex,
                _ => Self::Reserved,
            }
        }
    }

    #[bitfield(u32, repr = u32_le, from = u32_le::new, into = u32_le::get)]
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub struct PackedEventSuppression {
        #[bits(15)]
        pub offset: u16,
        pub wrap: bool,
        #[bits(2, default = EventSuppressionFlags::Enabled, from = EventSuppressionFlags::from_bits, into = EventSuppressionFlags::into_bits)]
        pub flags: EventSuppressionFlags,
        #[bits(14)]
        _reserved: u16,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use queue::*;
    use test_with_tracing::test;

    const FEATURE_BANK0_INIT: u32 = 0xf123_4567;
    const FEATURE_BANK1_INIT: u32 = 0xa5a5_07ff;
    const FEATURE_BANK0_NEXT: u32 = 0x8000_0000;
    const FEATURE_BANK1_NEXT: u32 = 0x8000_0001;
    const FEATURE_COMBINED_NEXT: u64 = 0x8000_0001_8000_0000;
    const FEATURE_ORIG_HI: u32 = 0xa5c3_7e19;
    const FEATURE_ORIG_LO: u32 = 0xd269_4bf0;
    const FEATURE_ORIG_BITS: u64 = ((FEATURE_ORIG_HI as u64) << 32) | FEATURE_ORIG_LO as u64;
    const FEATURE_BOUNDARY_WORDS: [u32; 5] = [0, u32::MAX, 1, 0x8000_0000, 0x5a3c_81e7];

    const SPLIT_ADDR: u64 = 0x0123_4567_89ab_cdef;
    const UPPER_ADDR: u64 = 0xf123_4567_89ab_cdef;
    const DESC_LEN: u32 = 0x1234_5678;
    const DESC_ID: u16 = 0x4321;
    const DESC_FLAGS_RAW: u16 = 0xc087;

    const MAX_PACKED_OFFSET: u16 = 0x7fff;
    const SAMPLE_PACKED_OFFSET: u16 = 0x1234;
    const EVENT_WIRE_ALL_SET: [u8; 4] = [0xff, 0xff, 0xfe, 0xa5];

    const STATUS_ALL_BITS: u8 = 0xff;
    const STATUS_WITHOUT_READY: u8 = 0xf3;
    const STATUS_RESERVED_ONLY: u8 = 0x20;
    const STATUS_ACK_AND_DRIVER: u8 = 0x23;

    fn split_wire(address: u64, length: u32, flags: u16, next: u16) -> [u8; 16] {
        let mut wire = [0; 16];
        wire[0..8].copy_from_slice(&address.to_le_bytes());
        wire[8..12].copy_from_slice(&length.to_le_bytes());
        wire[12..14].copy_from_slice(&flags.to_le_bytes());
        wire[14..16].copy_from_slice(&next.to_le_bytes());
        wire
    }

    fn packed_wire(address: u64, length: u32, buffer_id: u16, flags: u16) -> [u8; 16] {
        let mut wire = [0; 16];
        wire[0..8].copy_from_slice(&address.to_le_bytes());
        wire[8..12].copy_from_slice(&length.to_le_bytes());
        wire[12..14].copy_from_slice(&buffer_id.to_le_bytes());
        wire[14..16].copy_from_slice(&flags.to_le_bytes());
        wire
    }

    fn assert_packed_wire(desc: &PackedDescriptor, addr: u64, len: u32, id: u16, flags: u16) {
        assert_eq!(desc.as_bytes(), &packed_wire(addr, len, id, flags));
    }

    // Test: Negotiate two feature banks independently, including future bits.
    // Expected: Replacing either bank preserves the other, unknown selectors
    //           read zero, and writes to them cannot alter negotiated features.
    #[test]
    fn feature_bank_registers_preserve_other_bank() {
        let mut features = VirtioDeviceFeatures::new()
            .with_bank(0, FEATURE_BANK0_INIT)
            .with_bank(1, FEATURE_BANK1_INIT);
        assert_eq!(features.bank(0), FEATURE_BANK0_INIT);
        assert_eq!(features.bank(1), FEATURE_BANK1_INIT);
        assert!(features.version_1());
        assert!(features.ring_packed());
        features.set_bank(0, FEATURE_BANK0_NEXT);
        assert_eq!(features.bank(1), FEATURE_BANK1_INIT);
        features.set_bank(1, FEATURE_BANK1_NEXT);
        assert_eq!(features.bank(0), FEATURE_BANK0_NEXT);
        for index in [2, 31, usize::MAX] {
            assert_eq!(features.bank(index), 0);
            features.set_bank(index, u32::MAX);
            assert_eq!(features.into_bits(), FEATURE_COMBINED_NEXT);
        }
    }

    // Test: Decode a guest split descriptor and encode a packed completion.
    // Expected: Addresses, lengths, links, and ownership bits occupy the
    //           little-endian wire offsets without dropping reserved bits.
    #[test]
    fn descriptor_wire_layout_preserves_links_and_ownership() {
        let bytes = split_wire(SPLIT_ADDR, DESC_LEN, DESC_FLAGS_RAW, DESC_ID);
        let split = SplitDescriptor::read_from_bytes(&bytes).unwrap();
        assert_eq!(split.address.get(), SPLIT_ADDR);
        assert_eq!(split.length.get(), DESC_LEN);
        assert_eq!(split.next.get(), DESC_ID);
        let flags = split.flags();
        assert!(flags.next() && flags.write() && flags.indirect());
        assert!(flags.available() && flags.used());
        assert_eq!(flags.into_bits(), DESC_FLAGS_RAW);

        let packed = PackedDescriptor::new()
            .with_buffer_id(DESC_ID)
            .with_length(DESC_LEN)
            .with_flags(flags);
        assert_packed_wire(&packed, 0, DESC_LEN, DESC_ID, DESC_FLAGS_RAW);
        assert_eq!(packed.flags().into_bits(), DESC_FLAGS_RAW);
    }

    // Test: Exchange event suppression records with wrap and reserved flags.
    // Expected: The cursor and mode decode independently; reserved mode stays
    //           distinct so consumers can apply their documented fallback.
    #[test]
    fn packed_event_wire_layout_keeps_wrap_separate_from_mode() {
        let event = PackedEventSuppression::new()
            .with_offset(MAX_PACKED_OFFSET)
            .with_wrap(true)
            .with_flags(EventSuppressionFlags::DescriptorIndex);
        assert_eq!(event.as_bytes(), &[0xff, 0xff, 0x02, 0x00]);
        for (raw, expected) in [
            (0x00, EventSuppressionFlags::Enabled),
            (0x01, EventSuppressionFlags::Disabled),
            (0x02, EventSuppressionFlags::DescriptorIndex),
            (0x03, EventSuppressionFlags::Reserved),
        ] {
            let event = PackedEventSuppression::read_from_bytes(&[0x34, 0x92, raw, 0xfc]).unwrap();
            assert_eq!(event.offset(), SAMPLE_PACKED_OFFSET);
            assert!(event.wrap());
            assert_eq!(event.flags(), expected);
        }
    }

    // Test: Replace negotiated feature banks with zero, full, and edge words.
    // Expected: Mutation and builder replacement retain the untouched bank,
    //           clearing removes old features, and invalid selectors no-op.
    #[test]
    fn feature_bank_replacement_and_reset_preserve_peer_bank() {
        for bank in [0, 1] {
            for word in FEATURE_BOUNDARY_WORDS {
                let original = VirtioDeviceFeatures::from_bits(FEATURE_ORIG_BITS);
                let expected = if bank == 0 {
                    (u64::from(FEATURE_ORIG_HI) << 32) | u64::from(word)
                } else {
                    (u64::from(word) << 32) | u64::from(FEATURE_ORIG_LO)
                };
                let mut changed = original;
                changed.set_bank(bank, word);
                assert_eq!(changed.into_bits(), expected);
                assert_eq!(original.with_bank(bank, word).into_bits(), expected);
                assert_eq!(original.into_bits(), FEATURE_ORIG_BITS);
            }
        }

        let original = VirtioDeviceFeatures::from_bits(u64::MAX);
        for selector in [2, 32, usize::MAX] {
            assert_eq!(original.with_bank(selector, 0).into_bits(), u64::MAX);
        }
        let reset = original.with_bank(1, 0).with_bank(0, 0);
        assert_eq!(reset.into_bits(), 0);
        assert!(!reset.version_1());
        assert!(!reset.ring_indirect_desc());
    }

    // Test: Update a decoded packed descriptor with an upper-half DMA address.
    // Expected: Length, identifier, and flag builders modify only their wire
    //           fields, preserving the full address and every peer byte.
    #[test]
    fn packed_descriptor_updates_preserve_address_and_peer_fields() {
        let wire = packed_wire(UPPER_ADDR, DESC_LEN, DESC_ID, DESC_FLAGS_RAW);
        let decode = || PackedDescriptor::read_from_bytes(&wire).unwrap();
        let length = decode().with_length(0);
        let identifier = decode().with_buffer_id(u16::MAX);
        let flags = decode().with_flags(DescriptorFlags::from_bits(0));
        assert_packed_wire(&length, UPPER_ADDR, 0, DESC_ID, DESC_FLAGS_RAW);
        assert_packed_wire(&identifier, UPPER_ADDR, DESC_LEN, u16::MAX, DESC_FLAGS_RAW);
        assert_packed_wire(&flags, UPPER_ADDR, DESC_LEN, DESC_ID, 0);
        assert_eq!(length.address.get(), UPPER_ADDR);
        assert_eq!(length.flags().into_bits(), DESC_FLAGS_RAW);
        assert_eq!(flags.length.get(), DESC_LEN);
    }

    // Test: Edit cursor, wrap, and mode in an event record with reserved bits.
    // Expected: Each update preserves peer fields and opaque reserved bits;
    //           clearing wrap leaves the cursor and suppression mode intact.
    #[test]
    fn packed_event_updates_preserve_reserved_wire_bits() {
        let cursor = PackedEventSuppression::read_from_bytes(&EVENT_WIRE_ALL_SET)
            .unwrap()
            .with_offset(0);
        let wrap = PackedEventSuppression::read_from_bytes(&EVENT_WIRE_ALL_SET)
            .unwrap()
            .with_wrap(false);
        let mode = PackedEventSuppression::read_from_bytes(&EVENT_WIRE_ALL_SET)
            .unwrap()
            .with_flags(EventSuppressionFlags::Enabled);
        assert_eq!(cursor.as_bytes(), &[0x00, 0x80, 0xfe, 0xa5]);
        assert_eq!(wrap.as_bytes(), &[0xff, 0x7f, 0xfe, 0xa5]);
        assert_eq!(mode.as_bytes(), &[0xff, 0xff, 0xfc, 0xa5]);
        assert_eq!(cursor.flags(), EventSuppressionFlags::DescriptorIndex);
        assert_eq!(wrap.offset(), MAX_PACKED_OFFSET);
        assert!(!wrap.wrap());

        let updated = PackedEventSuppression::read_from_bytes(&EVENT_WIRE_ALL_SET)
            .unwrap()
            .with_offset(SAMPLE_PACKED_OFFSET)
            .with_wrap(false)
            .with_flags(EventSuppressionFlags::Disabled);
        assert_eq!(updated.as_bytes(), &[0x34, 0x12, 0xfd, 0xa5]);
    }

    // Test: Clear readiness in a status byte with failure and future bits set.
    // Expected: Readiness bits clear independently while failure, reset,
    //           suspend, and reserved state survive wire and u32 views.
    #[test]
    fn status_readiness_updates_preserve_failure_and_reserved_state() {
        let status = VirtioDeviceStatus::read_from_bytes(&[STATUS_ALL_BITS])
            .unwrap()
            .with_driver_ok(false)
            .with_features_ok(false);
        assert_eq!(status.as_bytes(), &[STATUS_WITHOUT_READY]);
        assert_eq!(status.as_u32(), u32::from(STATUS_WITHOUT_READY));
        assert!(status.acknowledge() && status.driver());
        assert!(status.failed() && status.device_needs_reset() && status.suspend());
        assert!(!status.driver_ok() && !status.features_ok());

        let acknowledged = VirtioDeviceStatus::read_from_bytes(&[STATUS_RESERVED_ONLY])
            .unwrap()
            .with_acknowledge(true)
            .with_driver(true);
        assert_eq!(acknowledged.as_bytes(), &[STATUS_ACK_AND_DRIVER]);
        assert_eq!(acknowledged.as_u32(), u32::from(STATUS_ACK_AND_DRIVER));
        assert!(!acknowledged.failed() && !acknowledged.device_needs_reset());
    }
}
