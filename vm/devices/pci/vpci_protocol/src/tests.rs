// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

const REMAPPED_MESSAGE_COUNT: u16 = 32;
const REMAPPED_DATA_PAYLOAD: u32 = 0x1234_5678;
const REMAPPED_ADDRESS: u64 = 0x0000_0001_fee0_0120;
const EDITED_DATA_PAYLOAD: u32 = 0x81;
const REMAPPED_WIRE_PREFIX: [u8; 16] = [
    0, 0, 32, 0, 0x78, 0x56, 0x34, 0x12, 0x20, 1, 0xe0, 0xfe, 1, 0, 0, 0,
];
const PROCESSOR_ARRAY_LEN: usize = 32;
const PROCESSOR_ID_STRIDE: usize = 257;
const LEGACY_VECTOR: u8 = 0x70;
const LEGACY_AFFINITY_ENDS: u64 = 0x8000_0000_0000_0001;
const LEGACY_AFFINITY_CPU17: u64 = 1 << 17;
const V2_VECTOR: u8 = 0x61;
const V2_RETARGETED_CPU: u16 = 0x4321;
const V3_WIDE_VECTOR: u32 = 0x12_3456;
const V3_UPDATED_VECTOR: u32 = 0x65_4321;
const UNKNOWN_DELIVERY_MODE: DeliveryMode = DeliveryMode(0xfe);
const MAX_PCI_DEVICE: u8 = 31;
const MAX_PCI_FUNCTION: u8 = 7;
const SAMPLE_SERIAL_NUM: u32 = 0x2468_ace0;
const SAMPLE_NUMA_NODE: u16 = 0xabcd;
const SAMPLE_BAR_ADDRESS: u64 = 0xfedc_ba98_7654_3210;
const SAMPLE_BAR_LEN: u32 = 0x1234_5678;
const UNKNOWN_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion(0x98ba_dcfe);
const UNKNOWN_ISOLATION: ResourceIsolation = ResourceIsolation(0xfedc_ba98);
const HIGH_BIT_VECTOR: u32 = 0x8000_0001;
const TDISP_WIDE_LENGTH: u64 = 0x1_0000_0002;

fn max_device_translate_header() -> DeviceTranslate {
    DeviceTranslate {
        message_type: MessageType::ASSIGNED_RESOURCES3,
        slot: max_slot(),
        mmio_resources: [PartialResourceDescriptor::new_zeroed(); 6],
        msi_resource_count: MAX_SUPPORTED_INTERRUPT_MESSAGES,
        reserved: 0,
    }
}

fn max_slot() -> SlotNumber {
    SlotNumber::new()
        .with_device(MAX_PCI_DEVICE)
        .with_function(MAX_PCI_FUNCTION)
}

fn distinct_processors(stride: usize) -> [u16; PROCESSOR_ARRAY_LEN] {
    std::array::from_fn(|i| u16::try_from(i * stride).unwrap())
}

// Supply remapped MSI fields with nonzero data and an address above 4 GiB.
fn translated_interrupt() -> MsiResourceRemapped {
    MsiResourceRemapped {
        reserved: 0,
        message_count: REMAPPED_MESSAGE_COUNT,
        data_payload: REMAPPED_DATA_PAYLOAD,
        address: REMAPPED_ADDRESS,
    }
}

// Verify the shared reply prefix and zero padding in every resource version.
fn assert_translated_wire(bytes: &[u8]) {
    assert_eq!(&bytes[..16], &REMAPPED_WIRE_PREFIX);
    assert!(bytes[16..].iter().all(|&byte| byte == 0));
}

fn sample_device_description() -> (DeviceDescription, [u8; 20]) {
    let device = DeviceDescription {
        pnp_id: PnpId {
            vendor_id: 0x1414,
            device_id: 0x1234,
            revision_id: 0x56,
            prog_if: 0x78,
            sub_class: 0x9a,
            base_class: 0xbc,
            sub_vendor_id: 0xdef0,
            sub_system_id: 0x1357,
        },
        slot: max_slot(),
        serial_num: SAMPLE_SERIAL_NUM,
    };
    let wire = [
        0x14, 0x14, 0x34, 0x12, 0x56, 0x78, 0x9a, 0xbc, 0xf0, 0xde, 0x57, 0x13, 0xff, 0, 0, 0,
        0xe0, 0xac, 0x68, 0x24,
    ];
    (device, wire)
}

fn sample_extended_description(device: &DeviceDescription) -> (DeviceDescription2, [u8; 28]) {
    let extended = DeviceDescription2 {
        pnp_id: device.pnp_id,
        slot: device.slot,
        serial_num: device.serial_num,
        flags: DeviceDescription2Flags::new()
            .with_numa_affinity_specified(true)
            .with_reserved(0x1234_5678),
        numa_node: SAMPLE_NUMA_NODE,
        rsvd: 0,
    };
    let wire = [
        0x14, 0x14, 0x34, 0x12, 0x56, 0x78, 0x9a, 0xbc, 0xf0, 0xde, 0x57, 0x13, 0xff, 0, 0, 0,
        0xe0, 0xac, 0x68, 0x24, 0xf1, 0xac, 0x68, 0x24, 0xcd, 0xab, 0, 0,
    ];
    (extended, wire)
}

// Test: Transport a legacy MSI request with affinity at both ends of its mask.
// Expected: Request/reply bytes retain the mask, count, and 64-bit address;
//       edits through either union view change only the selected wire fields.
#[test]
fn legacy_msi_request_and_reply_preserve_the_wire_fields() {
    let mut request = MsiResource::from(MsiResourceDescriptor {
        vector: LEGACY_VECTOR,
        delivery_mode: DeliveryMode::LOWEST_PRIORITY,
        vector_count: 32,
        reserved: [0; 2],
        processor_mask: LEGACY_AFFINITY_ENDS,
    });
    assert_eq!(
        request.as_bytes(),
        &[0x70, 1, 32, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x80]
    );
    assert_eq!(request.descriptor().processor_mask, LEGACY_AFFINITY_ENDS);
    request.descriptor_mut().processor_mask = LEGACY_AFFINITY_CPU17;
    assert_eq!(
        request.as_bytes(),
        &[0x70, 1, 32, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0]
    );
    let mut reply = MsiResource::from(translated_interrupt());
    assert_translated_wire(reply.as_bytes());
    assert_eq!(reply.remapped().address, REMAPPED_ADDRESS);
    reply.remapped_mut().data_payload = EDITED_DATA_PAYLOAD;
    assert_eq!(reply.remapped().data_payload, EDITED_DATA_PAYLOAD);
    assert_eq!(reply.remapped().address, REMAPPED_ADDRESS);
    assert_eq!(&reply.as_bytes()[4..8], &[0x81, 0, 0, 0]);
}

// Test: Transport all 32 distinct processor IDs in a version-two MSI resource.
// Expected: IDs wider than a legacy CPU mask retain their exact array offsets;
//       retargeting the last ID and editing reply data keep other bytes intact.
#[test]
fn msi_v2_keeps_the_complete_processor_array_and_reply_padding() {
    let processors = distinct_processors(PROCESSOR_ID_STRIDE);
    let mut request = MsiResource2::from(MsiResourceDescriptor2 {
        vector: V2_VECTOR,
        delivery_mode: DeliveryMode::FIXED,
        vector_count: 1,
        processor_count: PROCESSOR_ARRAY_LEN as u16,
        processor_array: processors,
        reserved: 0,
    });
    let mut expected = [0u8; 72];
    expected[..6].copy_from_slice(&[V2_VECTOR, 0, 1, 0, 32, 0]);
    for (i, processor) in processors.iter().enumerate() {
        expected[6 + i * 2..8 + i * 2].copy_from_slice(&processor.to_le_bytes());
    }
    assert_eq!(request.as_bytes(), expected);
    assert_eq!(request.descriptor().processor_array, processors);
    request.descriptor_mut().processor_array[31] = V2_RETARGETED_CPU;
    expected[68..70].copy_from_slice(&V2_RETARGETED_CPU.to_le_bytes());
    assert_eq!(request.as_bytes(), expected);
    let mut reply = MsiResource2::from(translated_interrupt());
    assert_translated_wire(reply.as_bytes());
    reply.remapped_mut().data_payload = EDITED_DATA_PAYLOAD;
    assert_eq!(reply.remapped().data_payload, EDITED_DATA_PAYLOAD);
    assert_eq!(reply.remapped().address, REMAPPED_ADDRESS);
    assert_eq!(&reply.as_bytes()[4..8], &[0x81, 0, 0, 0]);
    assert!(reply.as_bytes()[16..].iter().all(|&byte| byte == 0));
}

// Test: Transport a wide MSI vector and an unknown delivery mode in v3.
// Expected: Vector bits, all processor IDs, and the opaque mode survive;
//       request/reply padding stays zero and edits preserve the wide vector.
#[test]
fn msi_v3_preserves_wide_vectors_and_unknown_delivery_modes() {
    let processors = distinct_processors(PROCESSOR_ID_STRIDE);
    let mut request = MsiResource3::from(MsiResourceDescriptor3 {
        vector: V3_WIDE_VECTOR,
        delivery_mode: UNKNOWN_DELIVERY_MODE,
        reserved: 0,
        vector_count: 1,
        processor_count: PROCESSOR_ARRAY_LEN as u16,
        processor_array: processors,
        reserved2: 0,
    });
    let mut expected = [0u8; 80];
    expected[..10].copy_from_slice(&[0x56, 0x34, 0x12, 0, 0xfe, 0, 1, 0, 32, 0]);
    for (i, processor) in processors.iter().enumerate() {
        expected[10 + i * 2..12 + i * 2].copy_from_slice(&processor.to_le_bytes());
    }
    assert_eq!(request.as_bytes(), expected);
    assert_eq!(request.descriptor().delivery_mode, UNKNOWN_DELIVERY_MODE);
    request.descriptor_mut().vector = V3_UPDATED_VECTOR;
    expected[..4].copy_from_slice(&V3_UPDATED_VECTOR.to_le_bytes());
    assert_eq!(request.as_bytes(), expected);
    let mut reply = MsiResource3::from(translated_interrupt());
    assert_translated_wire(reply.as_bytes());
    reply.remapped_mut().data_payload = EDITED_DATA_PAYLOAD;
    assert_eq!(reply.remapped().address, REMAPPED_ADDRESS);
    assert_eq!(&reply.as_bytes()[4..8], &[0x81, 0, 0, 0]);
    assert!(reply.as_bytes()[16..].iter().all(|&byte| byte == 0));
}

// Test: Decode and edit PCI device/function and NUMA-validity packed fields.
// Expected: Boundary values occupy their protocol bits without changing
//       adjacent fields or opaque reserved bits.
#[test]
fn slot_and_numa_flag_edits_preserve_neighboring_bits() {
    let mut slot = SlotNumber::from_bits(0xa1b2_c3fd);
    assert_eq!(slot.device(), 29);
    assert_eq!(slot.function(), MAX_PCI_FUNCTION);
    assert_eq!(slot.reserved(), 0xa1_b2c3);
    slot.set_device(0);
    assert_eq!(slot.into_bits(), 0xa1b2_c3e0);
    slot.set_function(0);
    assert_eq!(slot.into_bits(), 0xa1b2_c300);
    slot.set_device(MAX_PCI_DEVICE);
    assert_eq!(slot.into_bits(), 0xa1b2_c31f);
    slot.set_function(MAX_PCI_FUNCTION);
    assert_eq!(slot.into_bits(), 0xa1b2_c3ff);
    assert_eq!(slot.as_bytes(), &[0xff, 0xc3, 0xb2, 0xa1]);

    let mut flags = DeviceDescription2Flags::from_bits(0xffff_fffe);
    assert!(!flags.numa_affinity_specified());
    assert_eq!(flags.reserved(), 0x7fff_ffff);
    flags.set_numa_affinity_specified(true);
    assert_eq!(flags.as_bytes(), &[0xff; 4]);
    flags.set_numa_affinity_specified(false);
    assert_eq!(flags.as_bytes(), &[0xfe, 0xff, 0xff, 0xff]);
}

// Test: Serialize legacy and NUMA-aware PCI device description records.
// Expected: Identity fields, slot, and serial retain their wire offsets, and
//       the extended record appends flags and NUMA node after the v1 prefix.
#[test]
fn bus_relation_device_records_keep_versioned_wire_layouts() {
    let (device, legacy_wire) = sample_device_description();
    assert_eq!(device.as_bytes(), legacy_wire);
    let (extended, extended_wire) = sample_extended_description(&device);
    assert_eq!(extended.as_bytes(), extended_wire);
    assert_eq!(&extended.as_bytes()[..legacy_wire.len()], &legacy_wire);
}

// Test: Frame QueryBusRelations and QueryBusRelations2 headers with two
//       extended device description records.
// Expected: Versioned opcodes match wire bytes and prefix parsing decodes
//       both records back-to-back with no trailing remainder.
#[test]
fn bus_relation_headers_frame_multiple_extended_records() {
    let (device, _) = sample_device_description();
    let (_, extended_wire) = sample_extended_description(&device);
    let legacy_header = QueryBusRelations {
        message_type: MessageType::BUS_RELATIONS,
        device_count: 2,
        device: [],
    };
    assert_eq!(legacy_header.as_bytes(), &[0, 0, 0x49, 0x42, 2, 0, 0, 0]);
    let extended_header = QueryBusRelations2 {
        message_type: MessageType::BUS_RELATIONS2,
        device_count: 2,
        device: [],
    };
    assert_eq!(
        extended_header.as_bytes(),
        &[0x19, 0, 0x49, 0x42, 2, 0, 0, 0]
    );
    let packet = [extended_header.as_bytes(), &extended_wire, &extended_wire].concat();
    let (header, records) = QueryBusRelations2::read_from_prefix(&packet).unwrap();
    assert_eq!(header.device_count, 2);
    let (first, rest) = DeviceDescription2::read_from_prefix(records).unwrap();
    let (second, rest) = DeviceDescription2::read_from_prefix(rest).unwrap();
    assert!(rest.is_empty());
    assert_eq!(first.pnp_id.sub_system_id, 0x1357);
    assert_eq!(second.serial_num, SAMPLE_SERIAL_NUM);
    assert_eq!(second.numa_node, SAMPLE_NUMA_NODE);
    assert!(second.flags.numa_affinity_specified());
}

// Test: Toggle each large-memory bit in ResourceFlags independently.
// Expected: The three size flags do not collide and reserved bits survive.
#[test]
fn large_memory_flags_remain_independent_of_reserved_bits() {
    let mut flags = ResourceFlags::from_bits(0xf9a5);
    assert!(!flags.large_40());
    assert!(!flags.large_48());
    assert!(flags.large_64());
    assert_eq!(flags.reserved(), 0x1a5);
    assert_eq!(flags.reserved2(), 0xf);
    flags.set_large_40(true);
    assert_eq!(flags.into_bits(), 0xfba5);
    flags.set_large_48(true);
    assert_eq!(flags.into_bits(), 0xffa5);
    flags.set_large_64(false);
    assert_eq!(flags.into_bits(), 0xf7a5);
}

// Test: Serialize and prefix-decode a high-address MEMORY_LARGE BAR descriptor.
// Expected: The 64-bit address starts immediately after the four-byte prefix
//       and trailing packet bytes remain unconsumed.
#[test]
fn large_memory_bar_descriptor_preserves_high_address_wire_layout() {
    let descriptor = PartialResourceDescriptor {
        resource_type: ResourceType::MEMORY_LARGE,
        share_disposition: 2,
        flags: ResourceFlags::new().with_large_40(true).with_large_64(true),
        address: SAMPLE_BAR_ADDRESS.into(),
        adjusted_len: SAMPLE_BAR_LEN,
        padding: 0,
    };
    let wire = [
        7, 2, 0, 0x0a, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x78, 0x56, 0x34, 0x12, 0,
        0, 0, 0,
    ];
    assert_eq!(descriptor.as_bytes(), wire);
    let packet = [wire.as_slice(), &[0x81, 0x23]].concat();
    let (decoded, remainder) = PartialResourceDescriptor::read_from_prefix(&packet).unwrap();
    assert_eq!(decoded.address.get(), SAMPLE_BAR_ADDRESS);
    assert_eq!(decoded.adjusted_len, SAMPLE_BAR_LEN);
    assert!(decoded.flags.large_40());
    assert!(!decoded.flags.large_48());
    assert!(decoded.flags.large_64());
    assert_eq!(remainder, &[0x81, 0x23]);
}

// Test: Exchange a version query and replies carrying protocol error statuses.
// Expected: Known replies keep NTSTATUS high bits and the negotiated version;
//       an unknown incoming version stays opaque rather than being narrowed.
#[test]
fn version_negotiation_keeps_unknown_versions_and_full_status_codes() {
    let query = QueryProtocolVersion {
        message_type: MessageType::QUERY_PROTOCOL_VERSION,
        protocol_version: ProtocolVersion::RB,
    };
    assert_eq!(query.as_bytes(), &[0x13, 0, 0x49, 0x42, 7, 0, 1, 0]);
    let unknown =
        QueryProtocolVersion::read_from_bytes(&[0x13, 0, 0x49, 0x42, 0xfe, 0xdc, 0xba, 0x98])
            .unwrap();
    assert_eq!(unknown.protocol_version, UNKNOWN_PROTOCOL_VERSION);
    for (status, status_bytes) in [
        (Status::SUCCESS, [0, 0, 0, 0]),
        (Status::UNSUCCESSFUL, [1, 0, 0, 0xc0]),
        (Status::REVISION_MISMATCH, [0x59, 0, 0, 0xc0]),
        (Status::BAD_DATA, [0x0b, 9, 0, 0xc0]),
        (Status::NOT_SUPPORTED, [0xbb, 0, 0, 0xc0]),
        (Status::INVALID_DEVICE_STATE, [0x84, 1, 0, 0xc0]),
    ] {
        let reply = QueryProtocolVersionReply {
            status,
            protocol_version: ProtocolVersion::RB,
        };
        assert_eq!(
            reply.as_bytes(),
            [status_bytes.as_slice(), &[7, 0, 1, 0]].concat()
        );
    }
}

// Test: Frame an isolation query and a reply with distinct BAR/DMA entries.
// Expected: All six BAR classifications precede DMA, unknown values round-trip
//       intact, and truncated fixed messages are rejected.
#[test]
fn isolation_messages_keep_each_bar_and_dma_classification_separate() {
    let query = VpciQueryIsolatedResources {
        message_type: MessageType::VPCI_QUERY_ISOLATED_RESOURCES,
        slot: max_slot(),
    };
    assert_eq!(query.as_bytes(), &[0x1e, 0, 0x49, 0x42, 0xff, 0, 0, 0]);
    let [inv, prv, shr] = [
        ResourceIsolation::INVALID,
        ResourceIsolation::PRIVATE,
        ResourceIsolation::SHARED,
    ];
    let reply = VpciIsolatedResourcesReply {
        status: Status::SUCCESS,
        bar_isolation: [inv, prv, shr, prv, shr, inv],
        dma_isolation: prv,
    };
    let mut wire = [
        0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0,
        0, 0,
    ];
    assert_eq!(reply.as_bytes(), wire);
    wire[12..16].copy_from_slice(&UNKNOWN_ISOLATION.0.to_le_bytes());
    let decoded = VpciIsolatedResourcesReply::read_from_bytes(&wire).unwrap();
    assert_eq!(decoded.bar_isolation[2], UNKNOWN_ISOLATION);
    assert_eq!(decoded.dma_isolation, prv);
    assert_eq!(decoded.as_bytes(), wire);
    assert!(VpciIsolatedResourcesReply::read_from_bytes(&wire[..31]).is_err());
    assert!(VpciQueryIsolatedResources::read_from_bytes(&query.as_bytes()[..7]).is_err());
}

// Test: Mutate both public views of an incoming, nonzero version-three union.
// Expected: Full-width vector/count fields survive; aliases expose the same
//       bytes and remapping changes neither later processor IDs nor union tail.
#[test]
fn msi_v3_views_alias_full_width_fields_without_clearing_other_bytes() {
    let mut resource = MsiResource3::read_from_bytes(&[0xff; 80]).unwrap();
    assert_eq!(resource.descriptor().vector, u32::MAX);
    assert_eq!(resource.descriptor().delivery_mode, DeliveryMode(0xff));
    assert_eq!(resource.descriptor().vector_count, u16::MAX);
    assert_eq!(resource.descriptor().processor_count, u16::MAX);
    assert_eq!(
        resource.descriptor().processor_array,
        [u16::MAX; PROCESSOR_ARRAY_LEN]
    );
    resource.remapped_mut().address = 0x0123_4567_89ab_cdef;
    let mut expected = [0xff; 80];
    expected[8..16].copy_from_slice(&[0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 1]);
    assert_eq!(resource.as_bytes(), expected);
    assert_eq!(resource.descriptor().processor_count, 0xcdef);
    assert_eq!(
        &resource.descriptor().processor_array[..3],
        &[0x89ab, 0x4567, 0x0123]
    );
    assert_eq!(&resource.descriptor().processor_array[3..], &[u16::MAX; 29]);
    resource.descriptor_mut().vector = 0x8000_0000;
    expected[..4].copy_from_slice(&[0, 0, 0, 0x80]);
    assert_eq!(resource.as_bytes(), expected);
    assert_eq!(resource.remapped().reserved, 0);
    assert_eq!(resource.remapped().message_count, 0x8000);
    assert_eq!(resource.remapped().data_payload, u32::MAX);
    assert_eq!(resource.remapped().address, 0x0123_4567_89ab_cdef);
}

// Test: Serialize DeviceTranslate header with maximum MSI resource count.
// Expected: Opcode, slot, six zeroed BARs, and count land at exact offsets.
#[test]
fn device_translate_header_preserves_bar_and_count_offsets() {
    let header = max_device_translate_header();
    let mut expected = [0; 136];
    expected[..8].copy_from_slice(&[0x1a, 0, 0x49, 0x42, 0xff, 0, 0, 0]);
    expected[128..132].copy_from_slice(&MAX_SUPPORTED_INTERRUPT_MESSAGES.to_le_bytes());
    assert_eq!(header.as_bytes(), expected);
}

// Test: Frame the maximum resource-translation packet with v3 MSI records.
// Expected: The header plus MAX_SUPPORTED_INTERRUPT_MESSAGES v3 records match
//       MAXIMUM_PACKET_SIZE, parse cleanly, and reject a truncated tail record.
#[test]
fn maximum_translation_packet_fits_advertised_transport_capacity() {
    let header = max_device_translate_header();
    let interrupt = MsiResource3::from(MsiResourceDescriptor3 {
        vector: HIGH_BIT_VECTOR,
        delivery_mode: DeliveryMode::FIXED,
        reserved: 0,
        vector_count: 1,
        processor_count: 1,
        processor_array: [0; PROCESSOR_ARRAY_LEN],
        reserved2: 0,
    });
    let mut packet = header.as_bytes().to_vec();
    for _ in 0..MAX_SUPPORTED_INTERRUPT_MESSAGES {
        packet.extend_from_slice(interrupt.as_bytes());
    }
    assert_eq!(packet.len(), MAXIMUM_PACKET_SIZE);
    let (decoded_header, mut rest) = DeviceTranslate::read_from_prefix(&packet).unwrap();
    assert_eq!(
        decoded_header.msi_resource_count,
        MAX_SUPPORTED_INTERRUPT_MESSAGES
    );
    for _ in 0..MAX_SUPPORTED_INTERRUPT_MESSAGES {
        let (decoded, remainder) = MsiResource3::read_from_prefix(rest).unwrap();
        assert_eq!(decoded.descriptor().vector, HIGH_BIT_VECTOR);
        rest = remainder;
    }
    assert!(rest.is_empty());
    let tail_start = packet.len() - size_of::<MsiResource3>();
    assert!(MsiResource3::read_from_bytes(&packet[tail_start..packet.len() - 1]).is_err());
}

// Test: Serialize TDISP command/reply headers with a length wider than 32 bits.
// Expected: Status or opcode precedes the slot and the full 64-bit length;
//       payload bytes remain outside the fixed header when reading a prefix.
#[test]
fn tdisp_headers_keep_wide_lengths_and_payload_framing() {
    let header = VpciTdispCommandHeader {
        message_type: MessageType::VPCI_TDISP_COMMAND,
        slot: max_slot(),
        data_length: TDISP_WIDE_LENGTH,
    };
    let wire = [0x1d, 0, 0x49, 0x42, 0xff, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0];
    assert_eq!(header.as_bytes(), wire);
    let reply = VpciTdispCommandHeaderReply {
        status: Status::BAD_DATA,
        slot: header.slot,
        data_length: TDISP_WIDE_LENGTH,
    };
    assert_eq!(
        reply.as_bytes(),
        &[0x0b, 9, 0, 0xc0, 0xff, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0]
    );
    let packet = [wire.as_slice(), &[0x81, 0x23, 0x45]].concat();
    let (decoded, payload) = VpciTdispCommandHeader::read_from_prefix(&packet).unwrap();
    assert_eq!(decoded.data_length, TDISP_WIDE_LENGTH);
    assert_eq!(payload, &[0x81, 0x23, 0x45]);
}
