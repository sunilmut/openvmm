// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::protocol;
use crate::rndisprot::*;
use net_backend_core::VlanMetadata;
use test_with_tracing::test;
use zerocopy::{FromBytes, IntoBytes};

// Test: Change IPv4/TCP checksum metadata into IPv6/UDP metadata.
// Expected: Exact wire flags and header offsets change without disturbing reserved
//       bits; the ten-bit offset boundary cannot overwrite adjacent fields.
#[test]
fn transmit_checksum_profiles_preserve_reserved_wire_bits() {
    let tcp4 = TxTcpIpChecksumInfo(u32::MAX)
        .set_is_ipv4(true)
        .set_is_ipv6(false)
        .set_tcp_checksum(true)
        .set_udp_checksum(false)
        .set_ip_header_checksum(true)
        .set_tcp_header_offset(34);
    assert_eq!(tcp4.as_bytes(), &[0xf5, 0xff, 0x22, 0xfc]);
    assert!(tcp4.is_ipv4());
    assert!(!tcp4.is_ipv6());
    assert!(tcp4.tcp_checksum());
    assert!(!tcp4.udp_checksum());
    assert!(tcp4.ip_header_checksum());
    assert_eq!(tcp4.tcp_header_offset(), 34);
    let udp6 = tcp4
        .set_is_ipv4(false)
        .set_is_ipv6(true)
        .set_tcp_checksum(false)
        .set_udp_checksum(true)
        .set_ip_header_checksum(false)
        .set_tcp_header_offset(54);
    assert_eq!(udp6.as_bytes(), &[0xea, 0xff, 0x36, 0xfc]);
    assert!(!udp6.is_ipv4());
    assert!(udp6.is_ipv6());
    assert!(!udp6.tcp_checksum());
    assert!(udp6.udp_checksum());
    assert!(!udp6.ip_header_checksum());
    let boundary = udp6.set_tcp_header_offset(1023);
    assert_eq!(boundary.as_bytes(), &[0xea, 0xff, 0xff, 0xff]);
    assert_eq!(boundary.tcp_header_offset(), 1023);
    let wrapped = boundary.set_tcp_header_offset(1024);
    assert_eq!(wrapped.as_bytes(), &[0xea, 0xff, 0, 0xfc]);
    assert_eq!(wrapped.tcp_header_offset(), 0);
}

// Test: Replace receive checksum evidence for valid TCP and corrupt UDP/TCP packets.
// Expected: Success, failure, loopback and invalid-value qualifiers retain their
//       distinct wire meanings, and replacing evidence clears stale flags.
#[test]
fn receive_checksum_evidence_does_not_mix_success_and_failure_flags() {
    let valid = RxTcpIpChecksumInfo(0xa5a5ffff)
        .set_tcp_checksum_failed(false)
        .set_udp_checksum_failed(false)
        .set_ip_checksum_failed(false)
        .set_tcp_checksum_succeeded(true)
        .set_udp_checksum_succeeded(false)
        .set_ip_checksum_succeeded(true)
        .set_loopback(true)
        .set_tcp_checksum_value_invalid(false)
        .set_ip_checksum_value_invalid(false);
    assert_eq!(valid.as_bytes(), &[0x68, 0xfe, 0xa5, 0xa5]);
    assert!(!valid.tcp_checksum_failed());
    assert!(!valid.udp_checksum_failed());
    assert!(!valid.ip_checksum_failed());
    assert!(valid.tcp_checksum_succeeded());
    assert!(!valid.udp_checksum_succeeded());
    assert!(valid.ip_checksum_succeeded());
    assert!(valid.loopback());
    assert!(!valid.tcp_checksum_value_invalid());
    assert!(!valid.ip_checksum_value_invalid());
    let udp_failure = valid
        .set_tcp_checksum_succeeded(false)
        .set_ip_checksum_succeeded(false)
        .set_loopback(false)
        .set_udp_checksum_failed(true)
        .set_ip_checksum_failed(true)
        .set_ip_checksum_value_invalid(true);
    assert_eq!(udp_failure.as_bytes(), &[6, 0xff, 0xa5, 0xa5]);
    assert!(udp_failure.udp_checksum_failed());
    assert!(udp_failure.ip_checksum_failed());
    assert!(udp_failure.ip_checksum_value_invalid());
    assert!(!udp_failure.tcp_checksum_succeeded());
    let tcp_failure = udp_failure
        .set_udp_checksum_failed(false)
        .set_ip_checksum_failed(false)
        .set_ip_checksum_value_invalid(false)
        .set_tcp_checksum_failed(true)
        .set_tcp_checksum_value_invalid(true)
        .set_ip_checksum_succeeded(true);
    assert_eq!(tcp_failure.as_bytes(), &[0xa1, 0xfe, 0xa5, 0xa5]);
    assert!(tcp_failure.tcp_checksum_failed());
    assert!(tcp_failure.tcp_checksum_value_invalid());
    assert!(!tcp_failure.udp_checksum_failed());
    let udp_success = tcp_failure
        .set_tcp_checksum_failed(false)
        .set_tcp_checksum_value_invalid(false)
        .set_ip_checksum_succeeded(false)
        .set_udp_checksum_succeeded(true);
    assert_eq!(udp_success.as_bytes(), &[0x10, 0xfe, 0xa5, 0xa5]);
    assert!(udp_success.udp_checksum_succeeded());
    assert!(!udp_success.tcp_checksum_succeeded());
    assert!(!udp_success.udp_checksum_failed());
    let cleared = udp_success.set_udp_checksum_succeeded(false);
    assert_eq!(cleared.as_bytes(), &[0, 0xfe, 0xa5, 0xa5]);
    assert!(!cleared.udp_checksum_succeeded());
}

// Test: Decode IPv4/IPv6 large-send metadata and maximum-width wire fields.
// Expected: MSS and TCP-header offsets remain distinct from type/IP-version bits;
//       IPv6 packets do not get classified as IPv4.
#[test]
fn large_send_wire_fields_preserve_mss_offset_and_ip_version() {
    for (word, mss, offset, ipv6) in [
        (0x422005b4u32, 1460, 34, false),
        (0xc36005a0, 1440, 54, true),
        (u32::MAX, 1048575, 1023, true),
        (0x40000000, 0, 0, false),
        (0x80000000, 0, 0, true),
    ] {
        let info = TcpLsoInfo::read_from_bytes(&word.to_le_bytes()).unwrap();
        assert_eq!(info.mss(), mss);
        assert_eq!(info.tcp_header_offset(), offset);
        assert_eq!(info.is_ipv6(), ipv6);
        assert_eq!(info.is_ipv4(), !ipv6);
    }
}

// Test: Translate VLAN priority, DEI and a full-width ID through RNDIS metadata.
// Expected: All tag fields survive; unrecognized reserved upper bits are not
//       copied into newly produced metadata.
#[test]
fn vlan_conversion_preserves_tag_fields_without_forwarding_reserved_bits() {
    let received = EthVlanInfo::read_from_bytes(&[0xcd, 0xab, 0xad, 0xde]).unwrap();
    let tag = VlanMetadata::from(received);
    assert_eq!(tag.priority(), 5);
    assert!(tag.drop_eligible_indicator());
    assert_eq!(tag.vlan_id(), 0xabc);
    let encoded = EthVlanInfo::from(tag);
    assert_eq!(encoded.as_bytes(), &[0xcd, 0xab, 0, 0]);
    let last_valid = VlanMetadata::new()
        .with_priority(7)
        .with_drop_eligible_indicator(true)
        .with_vlan_id(4094);
    let encoded = EthVlanInfo::from(last_valid);
    assert_eq!(encoded.as_bytes(), &[0xef, 0xff, 0, 0]);
    let decoded = VlanMetadata::from(encoded);
    assert_eq!(decoded.into_bits(), last_valid.into_bits());
    for (wire, id, expected) in [
        ([0, 0, 0xff, 0xff], 0, [0, 0, 0, 0]),
        ([0xf0, 0xff, 0xff, 0xff], 4095, [0xf0, 0xff, 0, 0]),
    ] {
        let received = EthVlanInfo::read_from_bytes(&wire).unwrap();
        let tag = VlanMetadata::from(received);
        assert_eq!(tag.priority(), 0);
        assert!(!tag.drop_eligible_indicator());
        assert_eq!(tag.vlan_id(), id);
        assert_eq!(EthVlanInfo::from(tag).as_bytes(), &expected);
    }
}

// Test: Decode a complete offload-control message with asymmetric and future modes.
// Expected: TX/RX directions stay distinct; no-change and unknown modes yield
//       no update rather than accidentally disabling existing offloads.
#[test]
fn offload_control_wire_modes_distinguish_directions_and_no_change() {
    let mut wire = [0u8; 20];
    wire[..4].copy_from_slice(&[0x80, 1, 20, 0]);
    wire[4..9].copy_from_slice(&[0, 1, 2, 3, 4]);
    wire[11] = 1;
    wire[12] = 2;
    let controls = NdisOffloadParameters::read_from_bytes(&wire).unwrap();
    assert_eq!(
        [
            controls.ipv4_checksum.tx_rx(),
            controls.tcp4_checksum.tx_rx(),
            controls.udp4_checksum.tx_rx(),
            controls.tcp6_checksum.tx_rx(),
            controls.udp6_checksum.tx_rx(),
        ],
        [
            None,
            Some((false, false)),
            Some((true, false)),
            Some((false, true)),
            Some((true, true)),
        ]
    );
    assert_eq!(controls.lsov1.enable(), None);
    assert_eq!(controls.lsov2_ipv4.enable(), Some(false));
    assert_eq!(controls.lsov2_ipv6.enable(), Some(true));
    wire[4..13].fill(0xff);
    let future = NdisOffloadParameters::read_from_bytes(&wire).unwrap();
    assert_eq!(future.as_bytes(), wire);
    for checksum in [
        future.ipv4_checksum,
        future.tcp4_checksum,
        future.udp4_checksum,
        future.tcp6_checksum,
        future.udp6_checksum,
    ] {
        assert_eq!(checksum.tx_rx(), None);
    }
    for lso in [future.lsov1, future.lsov2_ipv4, future.lsov2_ipv6] {
        assert_eq!(lso.enable(), None);
    }
}

// Test: Decode an NDIS configuration and replace its advertised capabilities.
// Expected: Each capability occupies its own wire bit; changing the flags
//       preserves reserved bytes and the enclosing MTU and reserved word.
#[test]
fn ndis_configuration_keeps_capabilities_and_reserved_bytes_independent() {
    let wire = [
        0x28, 0x23, 0, 0, 0, 0, 0, 0, 0xa5, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
    ];
    let mut config = protocol::Message2SendNdisConfig::read_from_bytes(&wire).unwrap();
    assert_eq!(config.mtu, 9000);
    assert_eq!(config.reserved, 0);
    let caps = config.capabilities;
    assert!(caps.vmq());
    assert!(!caps.chimney());
    assert!(caps.sriov());
    assert!(!caps.ieee_8021_q());
    assert!(!caps.correlation_id());
    assert!(caps.teaming());
    assert!(!caps.virtual_subnet_id());
    assert!(caps.rsc_over_vmbus());
    config.capabilities = caps
        .with_vmq(false)
        .with_chimney(true)
        .with_sriov(false)
        .with_ieee_8021_q(true)
        .with_correlation_id(true)
        .with_teaming(false)
        .with_virtual_subnet_id(true)
        .with_rsc_over_vmbus(false);
    assert_eq!(
        config.as_bytes(),
        &[
            0x28, 0x23, 0, 0, 0, 0, 0, 0, 0x5a, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde
        ]
    );
}

// Test: Read a legacy receive-buffer completion containing one buffer section.
// Expected: Status, count and all section bounds use their fixed wire offsets;
//       unknown status values survive without changing the section description.
#[test]
fn receive_buffer_completion_preserves_section_layout_and_unknown_status() {
    let wire = [
        102, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0x80, 0, 0, 0, 0, 6, 0, 0, 16, 0, 0, 0, 0x80, 0x60,
        0, 0,
    ];
    let (header, body) = protocol::MessageHeader::read_from_prefix(&wire).unwrap();
    assert_eq!(
        header.message_type,
        protocol::MESSAGE1_TYPE_SEND_RECEIVE_BUFFER_COMPLETE
    );
    let mut completion =
        protocol::Message1SendReceiveBufferComplete::read_from_bytes(body).unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);
    assert_eq!(completion.num_sections, 1);
    let section = completion.sections[0];
    assert_eq!(section.offset, 128);
    assert_eq!(section.sub_allocation_size, 1536);
    assert_eq!(section.num_sub_allocations, 16);
    assert_eq!(section.end_offset, 24704);
    completion.status = protocol::Status(0xdeadbeef);
    assert_eq!(
        completion.as_bytes(),
        &[
            0xef, 0xbe, 0xad, 0xde, 1, 0, 0, 0, 0x80, 0, 0, 0, 0, 6, 0, 0, 16, 0, 0, 0, 0x80, 0x60,
            0, 0,
        ]
    );
    let decoded =
        protocol::Message1SendReceiveBufferComplete::read_from_bytes(completion.as_bytes())
            .unwrap();
    assert_eq!(decoded.status.0, 0xdeadbeef);
}

// Test: Read RNDIS packet framing with checksum metadata and an Ethernet/IP/TCP frame.
// Expected: Packet offsets are relative to the body, metadata offsets to its
//       record, and the TCP offset to the frame, not to the RNDIS header.
#[test]
fn rndis_packet_offsets_locate_metadata_and_frame_headers() {
    let wire = [
        1, 0, 0, 0, 114, 0, 0, 0, 52, 0, 0, 0, 54, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 36,
        0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 5, 0,
        34, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 8, 0, 0x45, 0,
        0, 40, 0x12, 0x34, 0x40, 0, 0x40, 6, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2, 4, 0xd2, 0, 80,
        0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0x20, 0, 0, 0, 0, 0,
    ];
    let (header, body) = MessageHeader::read_from_prefix(&wire).unwrap();
    assert_eq!(header.message_type, MESSAGE_TYPE_PACKET_MSG);
    assert_eq!(header.message_length, 114);
    assert_eq!(wire.len(), 114);
    let (packet, _) = Packet::read_from_prefix(body).unwrap();
    assert_eq!(packet.data_offset, 52);
    assert_eq!(packet.data_length, 54);
    assert_eq!(packet.oob_data_offset, 0);
    assert_eq!(packet.oob_data_length, 0);
    assert_eq!(packet.num_oob_data_elements, 0);
    assert_eq!(packet.per_packet_info_offset, 36);
    assert_eq!(packet.per_packet_info_length, 16);
    assert_eq!(packet.vc_handle, 0);
    assert_eq!(packet.reserved, 0);
    let metadata = &body[packet.per_packet_info_offset as usize..packet.data_offset as usize];
    let (info, _) = PerPacketInfo::read_from_prefix(metadata).unwrap();
    assert_eq!(info.size, 16);
    assert_eq!(info.typ, PPI_TCP_IP_CHECKSUM);
    assert_eq!(info.per_packet_information_offset, 12);
    let checksum = TxTcpIpChecksumInfo::read_from_bytes(
        &metadata[info.per_packet_information_offset as usize..],
    )
    .unwrap();
    assert!(checksum.is_ipv4());
    assert!(checksum.tcp_checksum());
    assert!(!checksum.udp_checksum());
    assert_eq!(checksum.tcp_header_offset(), 34);
    let frame = &body[packet.data_offset as usize..];
    assert_eq!(frame.len(), 54);
    assert_eq!(&frame[..6], &[0, 0x11, 0x22, 0x33, 0x44, 0x55]);
    assert_eq!(&frame[12..14], &[8, 0]);
    assert_eq!(&frame[26..34], &[192, 0, 2, 1, 198, 51, 100, 2]);
    let tcp = checksum.tcp_header_offset() as usize;
    assert_eq!(&frame[tcp..tcp + 4], &[4, 0xd2, 0, 80]);
    let outgoing = Packet {
        data_offset: 52,
        data_length: 54,
        oob_data_offset: 0,
        oob_data_length: 0,
        num_oob_data_elements: 0,
        per_packet_info_offset: 36,
        per_packet_info_length: 16,
        vc_handle: 0,
        reserved: 0,
    };
    assert_eq!(outgoing.as_bytes(), &wire[8..44]);
}

// Test: Replace two-bit checksum and IPv6 large-send capability fields.
// Expected: Zero through three retain distinct wire values; replacing a field
//       cannot overwrite its neighbors or forward changes into reserved bits.
#[test]
fn offload_capability_fields_preserve_widths_and_reserved_bits() {
    let v4 = Ipv4ChecksumOffload::read_from_bytes(&[0xe4, 0xfd, 0xa5, 0x5a]).unwrap();
    assert_eq!(v4.ip_options_supported(), 0);
    assert_eq!(v4.tcp_options_supported(), 1);
    assert_eq!(v4.tcp_checksum(), 2);
    assert_eq!(v4.udp_checksum(), 3);
    assert_eq!(v4.ip_checksum(), 1);
    let v4 = v4
        .with_ip_options_supported(3)
        .with_tcp_options_supported(0)
        .with_tcp_checksum(1)
        .with_udp_checksum(2)
        .with_ip_checksum(0);
    assert_eq!(v4.as_bytes(), &[0x93, 0xfc, 0xa5, 0x5a]);
    let v6 = Ipv6ChecksumOffload::read_from_bytes(&[0xe4, 0xc6, 0x5a, 0xa5]).unwrap();
    assert_eq!(v6.ip_extension_headers_supported(), 0);
    assert_eq!(v6.tcp_options_supported(), 1);
    assert_eq!(v6.tcp_checksum(), 2);
    assert_eq!(v6.udp_checksum(), 3);
    let v6 = v6
        .with_ip_extension_headers_supported(3)
        .with_tcp_options_supported(0)
        .with_tcp_checksum(1)
        .with_udp_checksum(2);
    assert_eq!(v6.as_bytes(), &[0x93, 0xc6, 0x5a, 0xa5]);
    let lso = Ipv6LsoFlags::read_from_bytes(&[6, 0xcd, 0xab, 0x89]).unwrap();
    assert_eq!(lso.ip_extension_headers_supported(), 2);
    assert_eq!(lso.tcp_options_supported(), 1);
    let lso = lso
        .with_ip_extension_headers_supported(1)
        .with_tcp_options_supported(2);
    assert_eq!(lso.as_bytes(), &[9, 0xcd, 0xab, 0x89]);
}
