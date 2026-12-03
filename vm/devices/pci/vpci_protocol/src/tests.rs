// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

// Supply remapped MSI fields with nonzero data and an address above 4 GiB.
fn translated_interrupt() -> MsiResourceRemapped {
    MsiResourceRemapped {
        reserved: 0,
        message_count: 32,
        data_payload: 0x12345678,
        address: 0x00000001fee00120,
    }
}

// Verify the shared reply prefix and zero padding in every resource version.
fn assert_translated_wire(bytes: &[u8]) {
    assert_eq!(
        &bytes[..16],
        &[
            0, 0, 32, 0, 0x78, 0x56, 0x34, 0x12, 0x20, 1, 0xe0, 0xfe, 1, 0, 0, 0
        ]
    );
    assert!(bytes[16..].iter().all(|&byte| byte == 0));
}

// Test: Transport a legacy MSI request with affinity at both ends of its mask.
// Expected: Exact request/reply bytes retain the mask, count and 64-bit address;
//       edits through either union view change only the selected wire fields.
#[test]
fn legacy_msi_request_and_reply_preserve_the_wire_fields() {
    let mut request = MsiResource::from(MsiResourceDescriptor {
        vector: 0x70,
        delivery_mode: DeliveryMode::LOWEST_PRIORITY,
        vector_count: 32,
        reserved: [0; 2],
        processor_mask: 0x8000000000000001,
    });
    assert_eq!(
        request.as_bytes(),
        &[0x70, 1, 32, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x80]
    );
    assert_eq!(request.descriptor().processor_mask, 0x8000000000000001);
    request.descriptor_mut().processor_mask = 1 << 17;
    assert_eq!(
        request.as_bytes(),
        &[0x70, 1, 32, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0]
    );
    let mut reply = MsiResource::from(translated_interrupt());
    assert_translated_wire(reply.as_bytes());
    assert_eq!(reply.remapped().address, 0x00000001fee00120);
    reply.remapped_mut().data_payload = 0x81;
    assert_eq!(reply.remapped().data_payload, 0x81);
    assert_eq!(reply.remapped().address, 0x00000001fee00120);
    assert_eq!(&reply.as_bytes()[4..8], &[0x81, 0, 0, 0]);
}

// Test: Transport all 32 distinct processor IDs in a version-two MSI resource.
// Expected: IDs wider than a legacy CPU mask retain their exact array offsets;
//       retargeting the last ID and editing reply data preserve the other bytes.
#[test]
fn msi_v2_keeps_the_complete_processor_array_and_reply_padding() {
    let processors = std::array::from_fn(|i| u16::try_from(i * 257).unwrap());
    let mut request = MsiResource2::from(MsiResourceDescriptor2 {
        vector: 0x61,
        delivery_mode: DeliveryMode::FIXED,
        vector_count: 1,
        processor_count: 32,
        processor_array: processors,
        reserved: 0,
    });
    let mut expected = [0u8; 72];
    expected[..6].copy_from_slice(&[0x61, 0, 1, 0, 32, 0]);
    for (i, processor) in processors.iter().enumerate() {
        expected[6 + i * 2..8 + i * 2].copy_from_slice(&processor.to_le_bytes());
    }
    assert_eq!(request.as_bytes(), expected);
    assert_eq!(request.descriptor().processor_array, processors);
    request.descriptor_mut().processor_array[31] = 0x4321;
    expected[68..70].copy_from_slice(&[0x21, 0x43]);
    assert_eq!(request.as_bytes(), expected);
    let mut reply = MsiResource2::from(translated_interrupt());
    assert_translated_wire(reply.as_bytes());
    assert_eq!(reply.remapped().address, 0x00000001fee00120);
    reply.remapped_mut().data_payload = 0x81;
    assert_eq!(reply.remapped().data_payload, 0x81);
    assert_eq!(reply.remapped().address, 0x00000001fee00120);
    assert_eq!(&reply.as_bytes()[4..8], &[0x81, 0, 0, 0]);
    assert!(reply.as_bytes()[16..].iter().all(|&byte| byte == 0));
}

// Test: Transport a wide MSI vector and an unknown delivery mode in version three.
// Expected: Vector bits, all processor IDs and the opaque mode survive unchanged;
//       request/reply padding stays zero and edits do not truncate the wide vector.
#[test]
fn msi_v3_preserves_wide_vectors_and_unknown_delivery_modes() {
    let processors = std::array::from_fn(|i| u16::try_from(i * 257).unwrap());
    let mut request = MsiResource3::from(MsiResourceDescriptor3 {
        vector: 0x123456,
        delivery_mode: DeliveryMode(0xfe),
        reserved: 0,
        vector_count: 1,
        processor_count: 32,
        processor_array: processors,
        reserved2: 0,
    });
    let mut expected = [0u8; 80];
    expected[..10].copy_from_slice(&[0x56, 0x34, 0x12, 0, 0xfe, 0, 1, 0, 32, 0]);
    for (i, processor) in processors.iter().enumerate() {
        expected[10 + i * 2..12 + i * 2].copy_from_slice(&processor.to_le_bytes());
    }
    assert_eq!(request.as_bytes(), expected);
    assert_eq!(request.descriptor().processor_array, processors);
    assert_eq!(request.descriptor().delivery_mode, DeliveryMode(0xfe));
    request.descriptor_mut().vector = 0x654321;
    expected[..4].copy_from_slice(&[0x21, 0x43, 0x65, 0]);
    assert_eq!(request.as_bytes(), expected);
    assert_eq!(request.descriptor().vector, 0x654321);
    let mut reply = MsiResource3::from(translated_interrupt());
    assert_translated_wire(reply.as_bytes());
    assert_eq!(reply.remapped().address, 0x00000001fee00120);
    reply.remapped_mut().data_payload = 0x81;
    assert_eq!(reply.remapped().data_payload, 0x81);
    assert_eq!(reply.remapped().address, 0x00000001fee00120);
    assert_eq!(&reply.as_bytes()[4..8], &[0x81, 0, 0, 0]);
    assert!(reply.as_bytes()[16..].iter().all(|&byte| byte == 0));
}

// Test: Decode and edit PCI device/function and NUMA-validity packed fields.
// Expected: Boundary values occupy their protocol bits without changing
//       adjacent fields or opaque reserved bits.
#[test]
fn slot_and_numa_flag_edits_preserve_neighboring_bits() {
    let mut slot = SlotNumber::from_bits(0xa1b2c3fd);
    assert_eq!(slot.device(), 29);
    assert_eq!(slot.function(), 7);
    assert_eq!(slot.reserved(), 0xa1b2c3);
    slot.set_device(0);
    assert_eq!(slot.into_bits(), 0xa1b2c3e0);
    slot.set_function(0);
    assert_eq!(slot.into_bits(), 0xa1b2c300);
    slot.set_device(31);
    assert_eq!(slot.into_bits(), 0xa1b2c31f);
    slot.set_function(7);
    assert_eq!(slot.into_bits(), 0xa1b2c3ff);
    assert_eq!(slot.as_bytes(), &[0xff, 0xc3, 0xb2, 0xa1]);

    let mut flags = DeviceDescription2Flags::from_bits(0xfffffffe);
    assert!(!flags.numa_affinity_specified());
    assert_eq!(flags.reserved(), 0x7fffffff);
    flags.set_numa_affinity_specified(true);
    assert_eq!(flags.as_bytes(), &[0xff; 4]);
    flags.set_numa_affinity_specified(false);
    assert_eq!(flags.as_bytes(), &[0xfe, 0xff, 0xff, 0xff]);
}

// Test: Serialize bus relations with legacy and NUMA-aware device records.
// Expected: Identity fields, slot and serial retain their wire offsets;
//       the extended record adds flags and NUMA data after the legacy prefix.
#[test]
fn bus_relation_records_keep_versioned_identity_and_numa_layouts() {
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
        slot: SlotNumber::new().with_device(31).with_function(7),
        serial_num: 0x2468ace0,
    };
    let legacy_wire = [
        0x14, 0x14, 0x34, 0x12, 0x56, 0x78, 0x9a, 0xbc, 0xf0, 0xde, 0x57, 0x13, 0xff, 0, 0, 0,
        0xe0, 0xac, 0x68, 0x24,
    ];
    assert_eq!(device.as_bytes(), legacy_wire);
    let extended = DeviceDescription2 {
        pnp_id: device.pnp_id,
        slot: device.slot,
        serial_num: device.serial_num,
        flags: DeviceDescription2Flags::new()
            .with_numa_affinity_specified(true)
            .with_reserved(0x12345678),
        numa_node: 0xabcd,
        rsvd: 0,
    };
    let extended_wire = [
        0x14, 0x14, 0x34, 0x12, 0x56, 0x78, 0x9a, 0xbc, 0xf0, 0xde, 0x57, 0x13, 0xff, 0, 0, 0,
        0xe0, 0xac, 0x68, 0x24, 0xf1, 0xac, 0x68, 0x24, 0xcd, 0xab, 0, 0,
    ];
    assert_eq!(extended.as_bytes(), extended_wire);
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
    assert_eq!(second.serial_num, 0x2468ace0);
    assert_eq!(second.numa_node, 0xabcd);
    assert!(second.flags.numa_affinity_specified());
}

// Test: Edit large-memory flags and serialize a high-address BAR descriptor.
// Expected: The three size flags are independent, reserved bits survive,
//       and the 64-bit address starts immediately after the four-byte prefix.
#[test]
fn large_memory_flags_and_bar_wire_fields_remain_independent() {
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

    let descriptor = PartialResourceDescriptor {
        resource_type: ResourceType::MEMORY_LARGE,
        share_disposition: 2,
        flags: ResourceFlags::new().with_large_40(true).with_large_64(true),
        address: 0xfedcba9876543210.into(),
        adjusted_len: 0x12345678,
        padding: 0,
    };
    let wire = [
        7, 2, 0, 0x0a, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x78, 0x56, 0x34, 0x12, 0,
        0, 0, 0,
    ];
    assert_eq!(descriptor.as_bytes(), wire);
    let packet = [wire.as_slice(), &[0x81, 0x23]].concat();
    let (decoded, remainder) = PartialResourceDescriptor::read_from_prefix(&packet).unwrap();
    assert_eq!(decoded.address.get(), 0xfedcba9876543210);
    assert_eq!(decoded.adjusted_len, 0x12345678);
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
    assert_eq!(unknown.protocol_version, ProtocolVersion(0x98badcfe));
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
// Expected: All six BAR classifications precede DMA, including absent slots;
//       unknown values remain readable and truncated fixed replies are rejected.
#[test]
fn isolation_messages_keep_each_bar_and_dma_classification_separate() {
    let query = VpciQueryIsolatedResources {
        message_type: MessageType::VPCI_QUERY_ISOLATED_RESOURCES,
        slot: SlotNumber::new().with_device(31).with_function(7),
    };
    assert_eq!(query.as_bytes(), &[0x1e, 0, 0x49, 0x42, 0xff, 0, 0, 0]);
    let reply = VpciIsolatedResourcesReply {
        status: Status::SUCCESS,
        bar_isolation: [
            ResourceIsolation::INVALID,
            ResourceIsolation::PRIVATE,
            ResourceIsolation::SHARED,
            ResourceIsolation::PRIVATE,
            ResourceIsolation::SHARED,
            ResourceIsolation::INVALID,
        ],
        dma_isolation: ResourceIsolation::PRIVATE,
    };
    let mut wire = [
        0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0,
        0, 0,
    ];
    assert_eq!(reply.as_bytes(), wire);
    wire[12..16].copy_from_slice(&[0x98, 0xba, 0xdc, 0xfe]);
    let decoded = VpciIsolatedResourcesReply::read_from_bytes(&wire).unwrap();
    assert_eq!(decoded.bar_isolation[2], ResourceIsolation(0xfedcba98));
    assert_eq!(decoded.bar_isolation[0], ResourceIsolation::INVALID);
    assert_eq!(decoded.bar_isolation[5], ResourceIsolation::INVALID);
    assert_eq!(decoded.dma_isolation, ResourceIsolation::PRIVATE);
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
    assert_eq!(resource.descriptor().processor_array, [u16::MAX; 32]);
    resource.remapped_mut().address = 0x0123456789abcdef;
    let mut expected = [0xff; 80];
    expected[8..16].copy_from_slice(&[0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 1]);
    assert_eq!(resource.as_bytes(), expected);
    assert_eq!(resource.descriptor().processor_count, 0xcdef);
    assert_eq!(
        &resource.descriptor().processor_array[..3],
        &[0x89ab, 0x4567, 0x0123]
    );
    assert_eq!(&resource.descriptor().processor_array[3..], &[u16::MAX; 29]);
    resource.descriptor_mut().vector = 0x80000000;
    expected[..4].copy_from_slice(&[0, 0, 0, 0x80]);
    assert_eq!(resource.as_bytes(), expected);
    assert_eq!(resource.remapped().reserved, 0);
    assert_eq!(resource.remapped().message_count, 0x8000);
    assert_eq!(resource.remapped().data_payload, u32::MAX);
    assert_eq!(resource.remapped().address, 0x0123456789abcdef);
}

// Test: Frame the largest resource-translation request with version-three MSIs.
// Expected: Six BARs precede the count and 494 full-width interrupt records;
//       the last record fits exactly in the advertised transport capacity.
#[test]
fn maximum_translation_packet_keeps_bar_and_interrupt_array_boundaries() {
    let header = DeviceTranslate {
        message_type: MessageType::ASSIGNED_RESOURCES3,
        slot: SlotNumber::new().with_device(31).with_function(7),
        mmio_resources: [PartialResourceDescriptor::new_zeroed(); 6],
        msi_resource_count: 494,
        reserved: 0,
    };
    let mut expected_header = [0; 136];
    expected_header[..8].copy_from_slice(&[0x1a, 0, 0x49, 0x42, 0xff, 0, 0, 0]);
    expected_header[128..132].copy_from_slice(&[0xee, 1, 0, 0]);
    assert_eq!(header.as_bytes(), expected_header);
    let interrupt = MsiResource3::from(MsiResourceDescriptor3 {
        vector: 0x80000001,
        delivery_mode: DeliveryMode::FIXED,
        reserved: 0,
        vector_count: 1,
        processor_count: 1,
        processor_array: [0; 32],
        reserved2: 0,
    });
    let mut packet = header.as_bytes().to_vec();
    for _ in 0..494 {
        packet.extend_from_slice(interrupt.as_bytes());
    }
    assert_eq!(packet.len(), 39656);
    assert_eq!(packet.len(), MAXIMUM_PACKET_SIZE);
    let (decoded_header, mut rest) = DeviceTranslate::read_from_prefix(&packet).unwrap();
    assert_eq!(decoded_header.msi_resource_count, 494);
    for _ in 0..494 {
        let (decoded, remainder) = MsiResource3::read_from_prefix(rest).unwrap();
        assert_eq!(decoded.descriptor().vector, 0x80000001);
        assert_eq!(decoded.descriptor().vector_count, 1);
        rest = remainder;
    }
    assert!(rest.is_empty());
    assert!(MsiResource3::read_from_bytes(&packet[39576..39655]).is_err());
}

// Test: Serialize TDISP command/reply headers with a length wider than 32 bits.
// Expected: Status or opcode precedes the slot and the full 64-bit length;
//       payload bytes remain outside the fixed header when reading a prefix.
#[test]
fn tdisp_headers_keep_wide_lengths_and_payload_framing() {
    let header = VpciTdispCommandHeader {
        message_type: MessageType::VPCI_TDISP_COMMAND,
        slot: SlotNumber::new().with_device(31).with_function(7),
        data_length: 0x100000002,
    };
    let wire = [0x1d, 0, 0x49, 0x42, 0xff, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0];
    assert_eq!(header.as_bytes(), wire);
    let reply = VpciTdispCommandHeaderReply {
        status: Status::BAD_DATA,
        slot: header.slot,
        data_length: 0x100000002,
    };
    assert_eq!(
        reply.as_bytes(),
        &[0x0b, 9, 0, 0xc0, 0xff, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0]
    );
    let packet = [wire.as_slice(), &[0x81, 0x23, 0x45]].concat();
    let (decoded, payload) = VpciTdispCommandHeader::read_from_prefix(&packet).unwrap();
    assert_eq!(decoded.data_length, 0x100000002);
    assert_eq!(payload, &[0x81, 0x23, 0x45]);
}
