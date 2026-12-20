// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::protocol;
use crate::rndisprot::*;
use net_backend_core::VlanMetadata;
use test_with_tracing::test;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

const IPV4_TCP_HEADER_OFFSET: u16 = 34;
const IPV6_UDP_HEADER_OFFSET: u16 = 54;
const TCP_HEADER_OFFSET_MAX: u16 = 1023;
const TCP_HEADER_OFFSET_OVERFLOW: u16 = 1024;
const RX_CHECKSUM_SEED: u32 = 0xa5a5_ffff;
const VLAN_LAST_VALID_ID: u16 = 4094;
const VLAN_MAX_RAW_ID: u16 = 4095;
const JUMBO_MTU: u32 = 9000;
const UNKNOWN_VSP_STATUS: u32 = 0xdead_beef;

const LSO_VECTORS: [(u32, u32, u16, bool); 5] = [
    (0x4220_05b4, 1460, IPV4_TCP_HEADER_OFFSET, false),
    (0xc360_05a0, 1440, IPV6_UDP_HEADER_OFFSET, true),
    (u32::MAX, 0x000f_ffff, TCP_HEADER_OFFSET_MAX, true),
    (0x4000_0000, 0, 0, false),
    (0x8000_0000, 0, 0, true),
];
const NDIS_CONFIG_WIRE_INITIAL: [u8; 16] = [
    0x28, 0x23, 0, 0, 0, 0, 0, 0, 0xa5, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
];
const NDIS_CONFIG_WIRE_INVERTED: [u8; 16] = [
    0x28, 0x23, 0, 0, 0, 0, 0, 0, 0x5a, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
];
const RECV_BUF_COMPLETE_WIRE: [u8; 28] = [
    102, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0x80, 0, 0, 0, 0, 6, 0, 0, 16, 0, 0, 0, 0x80, 0x60, 0, 0,
];
const RECV_BUF_COMPLETE_UNKNOWN_WIRE: [u8; 24] = [
    0xef, 0xbe, 0xad, 0xde, 1, 0, 0, 0, 0x80, 0, 0, 0, 0, 6, 0, 0, 16, 0, 0, 0, 0x80, 0x60, 0, 0,
];
const RNDIS_PACKET_WIRE: [u8; 114] = [
    1, 0, 0, 0, 114, 0, 0, 0, 52, 0, 0, 0, 54, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 36, 0,
    0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 5, 0, 34, 0,
    0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 8, 0, 0x45, 0, 0, 40,
    0x12, 0x34, 0x40, 0, 0x40, 6, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2, 4, 0xd2, 0, 80, 0, 0, 0, 1,
    0, 0, 0, 0, 0x50, 2, 0x20, 0, 0, 0, 0, 0,
];

fn offload_control_wire() -> [u8; 20] {
    let mut wire = [0u8; 20];
    wire[..4].copy_from_slice(&[0x80, 1, 20, 0]);
    wire[4..9].copy_from_slice(&[0, 1, 2, 3, 4]);
    wire[11] = 1;
    wire[12] = 2;
    wire
}

// Test: Switch IPv4/TCP transmit checksum metadata to IPv6/UDP metadata.
// Expected: Wire flags and header offsets update cleanly while preserving all
//           reserved bits.
#[test]
fn tx_checksum_profiles_preserve_reserved_wire_bits() {
    let tcp4 = TxTcpIpChecksumInfo(u32::MAX)
        .set_is_ipv4(true)
        .set_is_ipv6(false)
        .set_tcp_checksum(true)
        .set_udp_checksum(false)
        .set_ip_header_checksum(true)
        .set_tcp_header_offset(IPV4_TCP_HEADER_OFFSET);
    assert_eq!(tcp4.as_bytes(), &[0xf5, 0xff, 0x22, 0xfc]);
    assert!(tcp4.is_ipv4() && !tcp4.is_ipv6());
    assert!(tcp4.tcp_checksum() && !tcp4.udp_checksum() && tcp4.ip_header_checksum());
    assert_eq!(tcp4.tcp_header_offset(), IPV4_TCP_HEADER_OFFSET);

    let udp6 = tcp4
        .set_is_ipv4(false)
        .set_is_ipv6(true)
        .set_tcp_checksum(false)
        .set_udp_checksum(true)
        .set_ip_header_checksum(false)
        .set_tcp_header_offset(IPV6_UDP_HEADER_OFFSET);
    assert_eq!(udp6.as_bytes(), &[0xea, 0xff, 0x36, 0xfc]);
    assert!(!udp6.is_ipv4() && udp6.is_ipv6());
    assert!(!udp6.tcp_checksum() && udp6.udp_checksum() && !udp6.ip_header_checksum());
}

// Test: Set the 10-bit TCP header offset to its maximum and wrap boundary.
// Expected: 1023 fills all 10 bits and 1024 wraps to 0 without overwriting
//           adjacent flags or reserved bits.
#[test]
fn tx_checksum_offset_boundary_preserves_neighbors() {
    let base = TxTcpIpChecksumInfo(u32::MAX)
        .set_is_ipv4(false)
        .set_is_ipv6(true)
        .set_tcp_checksum(false)
        .set_udp_checksum(true)
        .set_ip_header_checksum(false);
    let boundary = base.set_tcp_header_offset(TCP_HEADER_OFFSET_MAX);
    assert_eq!(boundary.as_bytes(), &[0xea, 0xff, 0xff, 0xff]);
    assert_eq!(boundary.tcp_header_offset(), TCP_HEADER_OFFSET_MAX);
    let wrapped = boundary.set_tcp_header_offset(TCP_HEADER_OFFSET_OVERFLOW);
    assert_eq!(wrapped.as_bytes(), &[0xea, 0xff, 0, 0xfc]);
    assert_eq!(wrapped.tcp_header_offset(), 0);
}

// Test: Set valid TCP/IP RX checksum evidence, then switch to UDP/IP failure.
// Expected: Success, failure, loopback, and invalid-value bits remain distinct
//           and preserve upper reserved bytes.
#[test]
fn rx_checksum_valid_and_udp_failure_preserve_reserved_bits() {
    let valid = RxTcpIpChecksumInfo(RX_CHECKSUM_SEED)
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
    assert!(!valid.tcp_checksum_failed() && !valid.udp_checksum_failed());
    assert!(!valid.ip_checksum_failed() && valid.tcp_checksum_succeeded());
    assert!(!valid.udp_checksum_succeeded() && valid.ip_checksum_succeeded());
    assert!(valid.loopback() && !valid.tcp_checksum_value_invalid());
    assert!(!valid.ip_checksum_value_invalid());

    let udp_failure = valid
        .set_tcp_checksum_succeeded(false)
        .set_ip_checksum_succeeded(false)
        .set_loopback(false)
        .set_udp_checksum_failed(true)
        .set_ip_checksum_failed(true)
        .set_ip_checksum_value_invalid(true);
    assert_eq!(udp_failure.as_bytes(), &[6, 0xff, 0xa5, 0xa5]);
    assert!(udp_failure.udp_checksum_failed() && udp_failure.ip_checksum_failed());
    assert!(udp_failure.ip_checksum_value_invalid() && !udp_failure.tcp_checksum_succeeded());
}

// Test: Replace UDP failure evidence with TCP failure, UDP success, and clear.
// Expected: Each transition clears stale flags and preserves reserved bytes.
#[test]
fn rx_checksum_tcp_failure_and_udp_success_clear_stale_flags() {
    let udp_failure = RxTcpIpChecksumInfo::read_from_bytes(&[6, 0xff, 0xa5, 0xa5]).unwrap();
    let tcp_failure = udp_failure
        .set_udp_checksum_failed(false)
        .set_ip_checksum_failed(false)
        .set_ip_checksum_value_invalid(false)
        .set_tcp_checksum_failed(true)
        .set_tcp_checksum_value_invalid(true)
        .set_ip_checksum_succeeded(true);
    assert_eq!(tcp_failure.as_bytes(), &[0xa1, 0xfe, 0xa5, 0xa5]);
    assert!(tcp_failure.tcp_checksum_failed() && tcp_failure.tcp_checksum_value_invalid());
    assert!(!tcp_failure.udp_checksum_failed());

    let udp_success = tcp_failure
        .set_tcp_checksum_failed(false)
        .set_tcp_checksum_value_invalid(false)
        .set_ip_checksum_succeeded(false)
        .set_udp_checksum_succeeded(true);
    assert_eq!(udp_success.as_bytes(), &[0x10, 0xfe, 0xa5, 0xa5]);
    assert!(udp_success.udp_checksum_succeeded() && !udp_success.tcp_checksum_succeeded());
    assert!(!udp_success.udp_checksum_failed());

    let cleared = udp_success.set_udp_checksum_succeeded(false);
    assert_eq!(cleared.as_bytes(), &[0, 0xfe, 0xa5, 0xa5]);
    assert!(!cleared.udp_checksum_succeeded());
}

// Test: Decode IPv4/IPv6 large-send metadata and maximum-width wire fields.
// Expected: MSS and TCP header offsets stay distinct from IP version bits;
//           IPv6 packets are never classified as IPv4.
#[test]
fn large_send_wire_fields_preserve_mss_offset_and_ip_version() {
    for (word, mss, offset, ipv6) in LSO_VECTORS {
        let info = TcpLsoInfo::read_from_bytes(&word.to_le_bytes()).unwrap();
        assert_eq!(info.mss(), mss);
        assert_eq!(info.tcp_header_offset(), offset);
        assert_eq!(info.is_ipv6(), ipv6);
        assert_eq!(info.is_ipv4(), !ipv6);
    }
}

// Test: Translate VLAN priority, DEI, and full-width ID through RNDIS metadata.
// Expected: All tag fields survive; unrecognized reserved upper bits are not
//           copied into newly produced metadata.
#[test]
fn vlan_conversion_preserves_tag_fields_without_forwarding_reserved_bits() {
    let received = EthVlanInfo::read_from_bytes(&[0xcd, 0xab, 0xad, 0xde]).unwrap();
    let tag = VlanMetadata::from(received);
    assert_eq!(tag.priority(), 5);
    assert!(tag.drop_eligible_indicator());
    assert_eq!(tag.vlan_id(), 0xabc);
    assert_eq!(EthVlanInfo::from(tag).as_bytes(), &[0xcd, 0xab, 0, 0]);

    let last_valid = VlanMetadata::new()
        .with_priority(7)
        .with_drop_eligible_indicator(true)
        .with_vlan_id(VLAN_LAST_VALID_ID);
    let encoded = EthVlanInfo::from(last_valid);
    assert_eq!(encoded.as_bytes(), &[0xef, 0xff, 0, 0]);
    assert_eq!(
        VlanMetadata::from(encoded).into_bits(),
        last_valid.into_bits()
    );
}

// Test: Convert VLAN boundary IDs (0 and 4095) carrying reserved upper bits.
// Expected: Boundary VLAN IDs survive while reserved upper bytes are cleared.
#[test]
fn vlan_boundary_ids_strip_reserved_upper_bytes() {
    for (wire, id, expected) in [
        ([0, 0, 0xff, 0xff], 0, [0, 0, 0, 0]),
        (
            [0xf0, 0xff, 0xff, 0xff],
            VLAN_MAX_RAW_ID,
            [0xf0, 0xff, 0, 0],
        ),
    ] {
        let tag = VlanMetadata::from(EthVlanInfo::read_from_bytes(&wire).unwrap());
        assert_eq!(tag.priority(), 0);
        assert!(!tag.drop_eligible_indicator());
        assert_eq!(tag.vlan_id(), id);
        assert_eq!(EthVlanInfo::from(tag).as_bytes(), &expected);
    }
}

// Test: Decode an offload-control message with asymmetric TX/RX and LSO modes.
// Expected: Each direction and LSO toggle decodes distinctly, and no-change
//           values yield None.
#[test]
fn offload_control_decodes_tx_rx_directions_and_lso_modes() {
    let controls = NdisOffloadParameters::read_from_bytes(&offload_control_wire()).unwrap();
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
}

// Test: Decode an offload-control message filled with unrecognized mode bytes.
// Expected: Unknown bytes round-trip intact and yield None rather than
//           accidentally disabling existing offloads.
#[test]
fn offload_control_treats_unknown_wire_modes_as_no_change() {
    let mut wire = offload_control_wire();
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
//           preserves reserved bytes and the enclosing MTU and reserved word.
#[test]
fn ndis_configuration_keeps_capabilities_and_reserved_bytes_independent() {
    let mut config =
        protocol::Message2SendNdisConfig::read_from_bytes(&NDIS_CONFIG_WIRE_INITIAL).unwrap();
    assert_eq!((config.mtu, config.reserved), (JUMBO_MTU, 0));
    let caps = config.capabilities;
    assert!(caps.vmq() && !caps.chimney() && caps.sriov() && !caps.ieee_8021_q());
    assert!(
        !caps.correlation_id()
            && caps.teaming()
            && !caps.virtual_subnet_id()
            && caps.rsc_over_vmbus()
    );
    config.capabilities = caps
        .with_vmq(false)
        .with_chimney(true)
        .with_sriov(false)
        .with_ieee_8021_q(true)
        .with_correlation_id(true)
        .with_teaming(false)
        .with_virtual_subnet_id(true)
        .with_rsc_over_vmbus(false);
    assert_eq!(config.as_bytes(), &NDIS_CONFIG_WIRE_INVERTED);
}

// Test: Read a legacy receive-buffer completion containing one buffer section.
// Expected: Status, count, and section bounds use fixed wire offsets; unknown
//           status values survive without changing the section description.
#[test]
fn receive_buffer_completion_preserves_section_layout_and_unknown_status() {
    let (header, body) =
        protocol::MessageHeader::read_from_prefix(&RECV_BUF_COMPLETE_WIRE).unwrap();
    assert_eq!(
        header.message_type,
        protocol::MESSAGE1_TYPE_SEND_RECEIVE_BUFFER_COMPLETE
    );
    let mut completion =
        protocol::Message1SendReceiveBufferComplete::read_from_bytes(body).unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);
    assert_eq!(completion.num_sections, 1);
    let section = completion.sections[0];
    assert_eq!(
        (
            section.offset,
            section.sub_allocation_size,
            section.num_sub_allocations,
            section.end_offset,
        ),
        (128, 1536, 16, 24704)
    );
    completion.status = protocol::Status(UNKNOWN_VSP_STATUS);
    assert_eq!(completion.as_bytes(), &RECV_BUF_COMPLETE_UNKNOWN_WIRE);
    let decoded =
        protocol::Message1SendReceiveBufferComplete::read_from_bytes(completion.as_bytes())
            .unwrap();
    assert_eq!(decoded.status.0, UNKNOWN_VSP_STATUS);
}

// Test: Read RNDIS packet framing and per-packet checksum metadata records.
// Expected: Packet fields round-trip to wire bytes and per-packet metadata
//           offsets locate the IPv4/TCP checksum descriptor.
#[test]
fn rndis_packet_header_and_metadata_offsets_round_trip() {
    let (header, body) = MessageHeader::read_from_prefix(&RNDIS_PACKET_WIRE).unwrap();
    assert_eq!(header.message_type, MESSAGE_TYPE_PACKET_MSG);
    assert_eq!(header.message_length as usize, RNDIS_PACKET_WIRE.len());
    let (packet, _) = Packet::read_from_prefix(body).unwrap();
    let expected = Packet {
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
    assert_eq!(packet.as_bytes(), expected.as_bytes());
    assert_eq!(expected.as_bytes(), &RNDIS_PACKET_WIRE[8..44]);
    let metadata = &body[packet.per_packet_info_offset as usize..packet.data_offset as usize];
    let (info, _) = PerPacketInfo::read_from_prefix(metadata).unwrap();
    assert_eq!(info.size, 16);
    assert_eq!(info.typ, PPI_TCP_IP_CHECKSUM);
    assert_eq!(info.per_packet_information_offset, 12);
    let ppi = &metadata[info.per_packet_information_offset as usize..];
    let checksum = TxTcpIpChecksumInfo::read_from_bytes(ppi).unwrap();
    assert!(checksum.is_ipv4() && checksum.tcp_checksum() && !checksum.udp_checksum());
    assert_eq!(checksum.tcp_header_offset(), IPV4_TCP_HEADER_OFFSET);
}

// Test: Resolve the Ethernet/IPv4/TCP frame bytes from RNDIS packet offsets.
// Expected: Data offset is relative to the body and the TCP header offset is
//           relative to the Ethernet frame rather than the RNDIS header.
#[test]
fn rndis_packet_offsets_locate_ethernet_ip_and_tcp_headers() {
    let (_, body) = MessageHeader::read_from_prefix(&RNDIS_PACKET_WIRE).unwrap();
    let (packet, _) = Packet::read_from_prefix(body).unwrap();
    let metadata = &body[packet.per_packet_info_offset as usize..packet.data_offset as usize];
    let (info, _) = PerPacketInfo::read_from_prefix(metadata).unwrap();
    let checksum = TxTcpIpChecksumInfo::read_from_bytes(
        &metadata[info.per_packet_information_offset as usize..],
    )
    .unwrap();
    let frame = &body[packet.data_offset as usize..];
    assert_eq!(frame.len(), packet.data_length as usize);
    assert_eq!(&frame[..6], &[0, 0x11, 0x22, 0x33, 0x44, 0x55]);
    assert_eq!(&frame[12..14], &[8, 0]);
    assert_eq!(&frame[26..34], &[192, 0, 2, 1, 198, 51, 100, 2]);
    let tcp = checksum.tcp_header_offset() as usize;
    assert_eq!(&frame[tcp..tcp + 4], &[4, 0xd2, 0, 80]);
}

// Test: Replace two-bit IPv4 checksum offload capability fields.
// Expected: Values 0..=3 keep distinct wire bits without overwriting neighbors
//           or upper reserved bytes.
#[test]
fn ipv4_checksum_offload_fields_preserve_reserved_bits() {
    let v4 = Ipv4ChecksumOffload::read_from_bytes(&[0xe4, 0xfd, 0xa5, 0x5a]).unwrap();
    assert_eq!(v4.ip_options_supported(), 0);
    assert_eq!(v4.tcp_options_supported(), 1);
    assert_eq!(v4.tcp_checksum(), 2);
    assert_eq!(v4.udp_checksum(), 3);
    assert_eq!(v4.ip_checksum(), 1);
    let updated = v4
        .with_ip_options_supported(3)
        .with_tcp_options_supported(0)
        .with_tcp_checksum(1)
        .with_udp_checksum(2)
        .with_ip_checksum(0);
    assert_eq!(updated.as_bytes(), &[0x93, 0xfc, 0xa5, 0x5a]);
}

// Test: Replace two-bit IPv6 checksum and LSO offload capability fields.
// Expected: Replacing fields preserves adjacent capability bits and upper
//           reserved bytes.
#[test]
fn ipv6_offload_capability_fields_preserve_reserved_bits() {
    let v6 = Ipv6ChecksumOffload::read_from_bytes(&[0xe4, 0xc6, 0x5a, 0xa5]).unwrap();
    assert_eq!(v6.ip_extension_headers_supported(), 0);
    assert_eq!(v6.tcp_options_supported(), 1);
    assert_eq!(v6.tcp_checksum(), 2);
    assert_eq!(v6.udp_checksum(), 3);
    let updated = v6
        .with_ip_extension_headers_supported(3)
        .with_tcp_options_supported(0)
        .with_tcp_checksum(1)
        .with_udp_checksum(2);
    assert_eq!(updated.as_bytes(), &[0x93, 0xc6, 0x5a, 0xa5]);

    let lso = Ipv6LsoFlags::read_from_bytes(&[6, 0xcd, 0xab, 0x89]).unwrap();
    assert_eq!(lso.ip_extension_headers_supported(), 2);
    assert_eq!(lso.tcp_options_supported(), 1);
    let updated_lso = lso
        .with_ip_extension_headers_supported(1)
        .with_tcp_options_supported(2);
    assert_eq!(updated_lso.as_bytes(), &[9, 0xcd, 0xab, 0x89]);
}
