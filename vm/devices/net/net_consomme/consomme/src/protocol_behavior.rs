// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ARP proxy, NDP router/neighbor advertisements, and DHCPv6 unit tests.

use super::*;
use crate::tests::TestClient;
use pal_async::DefaultDriver;
use smoltcp::wire::ArpOperation;
use smoltcp::wire::ArpPacket;
use smoltcp::wire::ArpRepr;
use smoltcp::wire::Ipv6Repr;
use smoltcp::wire::NdiscNeighborFlags;
use smoltcp::wire::NdiscRepr;
use smoltcp::wire::RawHardwareAddress;
use smoltcp::wire::UdpPacket;
use test_with_tracing::test;

fn params() -> ConsommeParams {
    let mut params = ConsommeParams::new().unwrap();
    params.skip_ipv6_checks = true;
    params.allow_host_local_access = true;
    params.internal_dns = false;
    params.nameservers.clear();
    params
}

fn ipv6(
    params: &ConsommeParams,
    source: Ipv6Address,
    destination: Ipv6Address,
    protocol: IpProtocol,
    payload: &[u8],
) -> Vec<u8> {
    let mut bytes = vec![0; 14 + 40 + payload.len()];
    let mut ethernet = EthernetFrame::new_unchecked(&mut bytes);
    EthernetRepr {
        src_addr: params.client_mac,
        dst_addr: params.gateway_mac_ipv6,
        ethertype: EthernetProtocol::Ipv6,
    }
    .emit(&mut ethernet);
    let mut ip = Ipv6Packet::new_unchecked(ethernet.payload_mut());
    Ipv6Repr {
        src_addr: source,
        dst_addr: destination,
        next_header: protocol,
        payload_len: payload.len(),
        hop_limit: 255,
    }
    .emit(&mut ip);
    ip.payload_mut().copy_from_slice(payload);
    bytes
}

fn ndp(params: &ConsommeParams, source: Ipv6Address, message: NdiscRepr<'_>) -> Vec<u8> {
    let destination = "ff02::2".parse().unwrap();
    let mut payload = vec![0; message.buffer_len()];
    let mut packet = Icmpv6Packet::new_unchecked(&mut payload);
    message.emit(&mut packet);
    packet.fill_checksum(&source, &destination);
    ipv6(params, source, destination, IpProtocol::Icmpv6, &payload)
}

fn dhcp6(params: &ConsommeParams, payload: &[u8]) -> Vec<u8> {
    let source = "fe80::2".parse().unwrap();
    let destination = "ff02::1:2".parse().unwrap();
    let mut udp_bytes = vec![0; 8 + payload.len()];
    let mut udp = UdpPacket::new_unchecked(&mut udp_bytes);
    udp.set_src_port(546);
    udp.set_dst_port(547);
    udp.set_len((8 + payload.len()).try_into().unwrap());
    udp.payload_mut().copy_from_slice(payload);
    udp.fill_checksum(&IpAddress::Ipv6(source), &IpAddress::Ipv6(destination));
    ipv6(params, source, destination, IpProtocol::Udp, &udp_bytes)
}

fn option(bytes: &mut Vec<u8>, code: u16, value: &[u8]) {
    bytes.extend_from_slice(&code.to_be_bytes());
    bytes.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(value);
}

fn options(mut bytes: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let code = u16::from_be_bytes(bytes[..2].try_into().unwrap());
        let length = usize::from(u16::from_be_bytes(bytes[2..4].try_into().unwrap()));
        result.push((code, bytes[4..4 + length].to_vec()));
        bytes = &bytes[4 + length..];
    }
    result
}

fn arp_request_frame(params: &ConsommeParams, target: Ipv4Address) -> Vec<u8> {
    let request = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr: params.client_mac,
        source_protocol_addr: params.client_ip,
        target_hardware_addr: EthernetAddress([0; 6]),
        target_protocol_addr: target,
    };
    let mut bytes = vec![0; 14 + request.buffer_len()];
    let mut frame = EthernetFrame::new_unchecked(&mut bytes);
    EthernetRepr {
        src_addr: params.client_mac,
        dst_addr: EthernetAddress::BROADCAST,
        ethertype: EthernetProtocol::Arp,
    }
    .emit(&mut frame);
    request.emit(&mut ArpPacket::new_unchecked(frame.payload_mut()));
    bytes
}

fn check_ra_case(driver: DefaultDriver, prefix: u8, advertise: bool, unicast: bool) {
    let mut p = params();
    p.prefix_len_ipv6 = prefix;
    p.advertise_routable_ipv6 = advertise;
    let dns: Ipv6Address = "2001:4860:4860::8888".parse().unwrap();
    if unicast {
        p.nameservers = vec![
            IpAddress::Ipv4(Ipv4Address::new(1, 1, 1, 1)),
            IpAddress::Ipv6("::1".parse().unwrap()),
            IpAddress::Ipv6(dns),
        ];
    }
    let source = if unicast { "fe80::2" } else { "::" }.parse().unwrap();
    let req = ndp(
        &p,
        source,
        NdiscRepr::RouterSolicit {
            lladdr: unicast.then(|| RawHardwareAddress::from(p.client_mac)),
        },
    );
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    stack
        .access(&mut client)
        .send(&req, &ChecksumState::NONE)
        .unwrap();
    assert_eq!(client.received_packets.len(), 1);
    let frame = EthernetFrame::new_checked(&client.received_packets[0]).unwrap();
    assert_eq!(frame.src_addr(), p.gateway_mac_ipv6);
    let exp_mac = if unicast {
        p.client_mac
    } else {
        EthernetAddress([0x33, 0x33, 0, 0, 0, 1])
    };
    assert_eq!(frame.dst_addr(), exp_mac);
    let ip = Ipv6Packet::new_checked(frame.payload()).unwrap();
    let exp_dst = if unicast {
        source
    } else {
        "ff02::1".parse().unwrap()
    };
    assert_eq!(
        (ip.src_addr(), ip.dst_addr(), ip.hop_limit()),
        (p.gateway_link_local_ipv6, exp_dst, 255)
    );
    let packet = Icmpv6Packet::new_checked(ip.payload()).unwrap();
    assert!(packet.verify_checksum(&ip.src_addr(), &ip.dst_addr()));
    let NdiscRepr::RouterAdvert {
        prefix_info, flags, ..
    } = NdiscRepr::parse(&packet).unwrap()
    else {
        panic!("expected router advertisement");
    };
    assert!(flags.is_empty() && prefix_info.is_some() == advertise);
    if let Some(info) = prefix_info {
        let base: Ipv6Address = "fd64:a050:cea6::".parse().unwrap();
        let mask = if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        };
        assert_eq!(
            (info.prefix_len, info.prefix.to_bits()),
            (prefix, base.to_bits() & mask)
        );
    }
    let mut opts = &packet.as_ref()[16..];
    let mut rdnss = None;
    while !opts.is_empty() {
        let len = usize::from(opts[1]) * 8;
        if opts[0] == 25 {
            rdnss = Some(opts[..len].to_vec());
        }
        opts = &opts[len..];
    }
    assert_eq!(
        rdnss.as_deref().map(|o| &o[8..]),
        unicast.then_some(dns.octets().as_slice())
    );
    let incoming = ipv6(
        &p,
        source,
        "ff02::1".parse().unwrap(),
        IpProtocol::Icmpv6,
        packet.as_ref(),
    );
    client.received_packets.clear();
    stack
        .access(&mut client)
        .send(&incoming, &ChecksumState::NONE)
        .unwrap();
    assert!(client.received_packets.is_empty());
}

fn assert_neighbor_advert(
    params: &ConsommeParams,
    bytes: &[u8],
    source: Ipv6Address,
    target: Ipv6Address,
) {
    let frame = EthernetFrame::new_checked(bytes).unwrap();
    assert_eq!(frame.dst_addr(), params.client_mac);
    let ip = Ipv6Packet::new_checked(frame.payload()).unwrap();
    assert_eq!((ip.src_addr(), ip.dst_addr()), (target, source));
    let packet = Icmpv6Packet::new_checked(ip.payload()).unwrap();
    assert!(packet.verify_checksum(&ip.src_addr(), &ip.dst_addr()));
    let NdiscRepr::NeighborAdvert {
        flags,
        target_addr,
        lladdr,
    } = NdiscRepr::parse(&packet).unwrap()
    else {
        panic!("expected neighbor advertisement");
    };
    assert_eq!(
        (target_addr, lladdr),
        (target, Some(params.gateway_mac_ipv6.into()))
    );
    let required =
        NdiscNeighborFlags::SOLICITED | NdiscNeighborFlags::OVERRIDE | NdiscNeighborFlags::ROUTER;
    assert!(flags.contains(required));
}

fn check_dhcp6_info_reply(driver: DefaultDriver, advertise_dns: bool) {
    let mut p = params();
    let dns: Ipv6Address = "2606:4700:4700::1111".parse().unwrap();
    if advertise_dns {
        p.nameservers.push(IpAddress::Ipv6(dns));
    }
    let mut req = vec![11, 0x12, 0x34, 0x56];
    option(&mut req, 1, b"client-identity");
    option(&mut req, 2, b"ignored-server");
    option(&mut req, 23, &dns.octets());
    option(&mut req, 999, b"ignored-option");
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    stack
        .access(&mut client)
        .send(&dhcp6(&p, &req), &ChecksumState::NONE)
        .unwrap();
    assert_eq!(client.received_packets.len(), 1);
    let frame = EthernetFrame::new_checked(&client.received_packets[0]).unwrap();
    assert_eq!(frame.dst_addr(), p.client_mac);
    let ip = Ipv6Packet::new_checked(frame.payload()).unwrap();
    assert_eq!(
        (ip.src_addr(), ip.dst_addr()),
        (p.gateway_link_local_ipv6, "fe80::2".parse().unwrap())
    );
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!((udp.src_port(), udp.dst_port()), (547, 546));
    assert!(udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
    assert_eq!(&udp.payload()[..4], &[7, 0x12, 0x34, 0x56]);
    let opts = options(&udp.payload()[4..]);
    assert_eq!(
        opts.iter().find(|(c, _)| *c == 1).unwrap().1,
        b"client-identity"
    );
    let mut duid = vec![0, 3, 0, 1];
    duid.extend_from_slice(&p.gateway_mac_ipv6.0);
    assert_eq!(opts.iter().find(|(c, _)| *c == 2).unwrap().1, duid);
    let dns_opt = opts
        .iter()
        .find(|(c, _)| *c == 23)
        .map(|(_, v)| v.as_slice());
    assert_eq!(dns_opt, advertise_dns.then_some(dns.octets().as_slice()));
}

fn assert_arp_reply(p: &ConsommeParams, reply: &[u8], target: Ipv4Address) {
    let frame = EthernetFrame::new_checked(reply).unwrap();
    let parsed = ArpRepr::parse(&ArpPacket::new_checked(frame.payload()).unwrap()).unwrap();
    let expected = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Reply,
        source_hardware_addr: p.gateway_mac,
        source_protocol_addr: target,
        target_hardware_addr: p.client_mac,
        target_protocol_addr: p.client_ip,
    };
    assert_eq!((frame.dst_addr(), parsed), (p.client_mac, expected));
}

// Test: Request ARP for gateway, local, guest, and remote IPs plus bad frames.
// Expected: Only gateway-proxied IPs get replies; replies/short frames fail.
#[pal_async::async_test]
async fn arp_proxy_replies_only_for_gateway_owned_subnet_addresses(driver: DefaultDriver) {
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    for (target, answer) in [
        (p.gateway_ip, true),
        (Ipv4Address::new(10, 0, 0, 77), true),
        (p.client_ip, false),
        (Ipv4Address::new(192, 0, 2, 1), false),
    ] {
        let bytes = arp_request_frame(&p, target);
        stack
            .access(&mut client)
            .send(&bytes, &ChecksumState::NONE)
            .unwrap();
        assert_eq!(client.received_packets.len(), usize::from(answer));
        if answer {
            let reply = client.received_packets.pop().unwrap();
            assert_arp_reply(&p, &reply, target);
            let res = stack.access(&mut client).send(&reply, &ChecksumState::NONE);
            assert!(matches!(res, Err(DropReason::UnsupportedArp)));
        }
        let short = stack
            .access(&mut client)
            .send(&bytes[..15], &ChecksumState::NONE);
        assert!(matches!(short, Err(DropReason::Packet(_))));
    }
}

// Test: Solicit RAs across prefix lengths, autonomous flags, and RDNSS modes.
// Expected: Addressing, prefix bits, RDNSS, and checksums match on the wire.
#[pal_async::async_test]
async fn router_advertisements_encode_prefix_dns_and_reply_addressing(driver: DefaultDriver) {
    for (prefix, advertise, unicast) in [
        (0, true, false),
        (64, true, true),
        (128, true, true),
        (64, false, false),
    ] {
        check_ra_case(driver.clone(), prefix, advertise, unicast);
    }
}

// Test: Solicit router with unspecified source+LLADDR and with a foreign MAC.
// Expected: Unspecified+LLADDR is MalformedPacket; foreign MAC is ignored.
#[pal_async::async_test]
async fn router_solicitations_validate_source_link_layer_identity(driver: DefaultDriver) {
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    let malformed = ndp(
        &p,
        "::".parse().unwrap(),
        NdiscRepr::RouterSolicit {
            lladdr: Some(p.client_mac.into()),
        },
    );
    assert!(matches!(
        stack
            .access(&mut client)
            .send(&malformed, &ChecksumState::NONE),
        Err(DropReason::MalformedPacket)
    ));
    let foreign = ndp(
        &p,
        "fe80::2".parse().unwrap(),
        NdiscRepr::RouterSolicit {
            lladdr: Some(EthernetAddress([2, 3, 4, 5, 6, 7]).into()),
        },
    );
    stack
        .access(&mut client)
        .send(&foreign, &ChecksumState::NONE)
        .unwrap();
    assert!(client.received_packets.is_empty());
}

// Test: Resolve IPv6 neighbors for gateway, proxied local, guest, and remote.
// Expected: Only gateway-owned local targets receive solicited advertisements.
#[pal_async::async_test]
async fn neighbor_resolution_advertises_only_gateway_owned_addresses(driver: DefaultDriver) {
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    let source = "fe80::2".parse().unwrap();
    for (target, answer) in [
        (p.gateway_link_local_ipv6, true),
        ("fe80::77".parse().unwrap(), true),
        (source, false),
        ("2001:db8::77".parse().unwrap(), false),
    ] {
        let req = ndp(
            &p,
            source,
            NdiscRepr::NeighborSolicit {
                target_addr: target,
                lladdr: Some(p.client_mac.into()),
            },
        );
        stack
            .access(&mut client)
            .send(&req, &ChecksumState::NONE)
            .unwrap();
        assert_eq!(client.received_packets.len(), usize::from(answer));
        if answer {
            assert_neighbor_advert(&p, &client.received_packets.pop().unwrap(), source, target);
        }
    }
}

fn send_ndp(
    stack: &mut Consomme,
    client: &mut TestClient,
    p: &ConsommeParams,
    src: Ipv6Address,
    msg: NdiscRepr<'_>,
) -> Result<(), DropReason> {
    stack
        .access(client)
        .send(&ndp(p, src, msg), &ChecksumState::NONE)
}

fn ns(target_addr: Ipv6Address, lladdr: Option<EthernetAddress>) -> NdiscRepr<'static> {
    NdiscRepr::NeighborSolicit {
        target_addr,
        lladdr: lladdr.map(Into::into),
    }
}

fn na(target_addr: Ipv6Address) -> NdiscRepr<'static> {
    NdiscRepr::NeighborAdvert {
        target_addr,
        flags: NdiscNeighborFlags::empty(),
        lladdr: None,
    }
}

// Test: Send DAD solicitations, malformed DAD, foreign LLADDR, and NA frames.
// Expected: Bad DAD returns MalformedPacket; all others emit zero replies.
#[pal_async::async_test]
async fn neighbor_validation_and_duplicate_address_detection(driver: DefaultDriver) {
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    let unspec: Ipv6Address = "::".parse().unwrap();
    for target in ["fe80::2", "2001:db8::2", "2001:db8::200:ff:fe00:100"] {
        let msg = ns(target.parse().unwrap(), None);
        send_ndp(&mut stack, &mut client, &p, unspec, msg).unwrap();
    }
    let bad = ns(p.gateway_link_local_ipv6, Some(p.client_mac));
    let res = send_ndp(&mut stack, &mut client, &p, unspec, bad);
    assert!(matches!(res, Err(DropReason::MalformedPacket)));
    let src: Ipv6Address = "fe80::2".parse().unwrap();
    for lladdr in [None, Some(EthernetAddress([2, 3, 4, 5, 6, 7]))] {
        let msg = ns(p.gateway_link_local_ipv6, lladdr);
        send_ndp(&mut stack, &mut client, &p, src, msg).unwrap();
    }
    send_ndp(&mut stack, &mut client, &p, src, na(src)).unwrap();
    assert!(client.received_packets.is_empty());
}

// Test: Request DHCPv6 information with and without configured IPv6 DNS.
// Expected: Replies echo transaction/client ID, gateway DUID-LL, and DNS.
#[pal_async::async_test]
async fn dhcpv6_information_replies_encode_identity_and_dns(driver: DefaultDriver) {
    for advertise_dns in [false, true] {
        check_dhcp6_info_reply(driver.clone(), advertise_dns);
    }
}

const BAD_DHCPV6_PAYLOADS: &[&[u8]] = &[
    &[],
    &[11, 1, 2],
    &[11, 1, 2, 3, 0, 1, 0, 9, 0],
    &[11, 1, 2, 3, 0, 23, 0, 1, 0],
];

fn assert_dhcp6_reply_header(p: &ConsommeParams, bytes: &[u8]) {
    let eth = EthernetFrame::new_checked(bytes).unwrap();
    let ip = Ipv6Packet::new_checked(eth.payload()).unwrap();
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(
        (eth.src_addr(), eth.dst_addr()),
        (p.gateway_mac_ipv6, p.client_mac)
    );
    assert_eq!(
        (udp.src_port(), udp.dst_port(), &udp.payload()[..4]),
        (547, 546, &[7, 1, 2, 3][..])
    );
    assert!(udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
}

// Test: Send short/bad DHCPv6 payloads and unsupported type, then valid one.
// Expected: Invalid datagrams return typed drop reasons; valid request works.
#[pal_async::async_test]
async fn dhcpv6_rejects_malformed_input_and_recovers(driver: DefaultDriver) {
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    for &payload in BAD_DHCPV6_PAYLOADS {
        let res = stack
            .access(&mut client)
            .send(&dhcp6(&p, payload), &ChecksumState::NONE);
        assert!(matches!(res, Err(DropReason::MalformedPacket)));
        assert!(client.received_packets.is_empty());
    }
    let unsup = stack
        .access(&mut client)
        .send(&dhcp6(&p, &[1, 1, 2, 3]), &ChecksumState::NONE);
    assert!(matches!(unsup, Err(DropReason::UnsupportedDhcpv6(_))));
    stack
        .access(&mut client)
        .send(&dhcp6(&p, &[11, 1, 2, 3]), &ChecksumState::NONE)
        .unwrap();
    assert_eq!(client.received_packets.len(), 1);
    assert_dhcp6_reply_header(&p, &client.received_packets[0]);
}

#[path = "transport_behavior.rs"]
mod transport_behavior;

fn check_ndp_hop_limit(driver: DefaultDriver, p: &ConsommeParams, message: NdiscRepr<'_>) {
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    let mut bytes = ndp(p, "fe80::2".parse().unwrap(), message);
    for hop_limit in [255, 254, 64, 0] {
        let mut frame = EthernetFrame::new_unchecked(&mut bytes);
        Ipv6Packet::new_unchecked(frame.payload_mut()).set_hop_limit(hop_limit);
        let res = stack.access(&mut client).send(&bytes, &ChecksumState::NONE);
        if hop_limit == 255 {
            res.unwrap();
            assert_eq!(client.received_packets.len(), 1);
        } else {
            assert!(
                client.received_packets.is_empty(),
                "hop {hop_limit} replied: {res:?}"
            );
        }
        client.received_packets.clear();
    }
}

// IGNORED: Consomme sends advertisements for NDP solicitations whose IPv6 hop
//       limit is not 255, instead of discarding them as RFC 4861 requires.
//
// Test: Send router and neighbor solicitations with valid and bad hop limits.
// Expected: Hop limit 255 permits a reply; lower limits produce no reply.
#[pal_async::async_test]
#[ignore = "NDP receive path does not validate the IPv6 hop limit"]
async fn ndp_solicitations_require_the_link_local_hop_limit(driver: DefaultDriver) {
    let p = params();
    for message in [
        NdiscRepr::RouterSolicit {
            lladdr: Some(p.client_mac.into()),
        },
        ns(p.gateway_link_local_ipv6, Some(p.client_mac)),
    ] {
        check_ndp_hop_limit(driver.clone(), &p, message);
    }
}
