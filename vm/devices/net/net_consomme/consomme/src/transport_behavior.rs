// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Gateway ICMP, UDP mapping/forwarding, CIDR, and malformed IP frame tests.

use super::*;
use crate::tests::DriverThread;
use crate::tests::WakeChannel;
use smoltcp::wire::Icmpv4Message;
use smoltcp::wire::Icmpv4Packet;
use smoltcp::wire::Ipv4Repr;
use std::net::Ipv6Addr;
use std::net::UdpSocket;
use test_with_tracing::test;

fn ipv4(
    params: &ConsommeParams,
    source: Ipv4Address,
    destination: Ipv4Address,
    protocol: IpProtocol,
    payload: &[u8],
) -> Vec<u8> {
    let mut bytes = vec![0; 14 + 20 + payload.len()];
    let mut ethernet = EthernetFrame::new_unchecked(&mut bytes);
    EthernetRepr {
        src_addr: params.client_mac,
        dst_addr: params.gateway_mac,
        ethertype: EthernetProtocol::Ipv4,
    }
    .emit(&mut ethernet);
    let mut ip = Ipv4Packet::new_unchecked(ethernet.payload_mut());
    Ipv4Repr {
        src_addr: source,
        dst_addr: destination,
        next_header: protocol,
        payload_len: payload.len(),
        hop_limit: 64,
    }
    .emit(&mut ip, &ChecksumCapabilities::default());
    ip.payload_mut().copy_from_slice(payload);
    bytes
}

fn udp(
    params: &ConsommeParams,
    source: IpAddress,
    destination: IpAddress,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut bytes = vec![0; 8 + payload.len()];
    let mut packet = UdpPacket::new_unchecked(&mut bytes);
    packet.set_src_port(source_port);
    packet.set_dst_port(destination_port);
    packet.set_len((8 + payload.len()).try_into().unwrap());
    packet.payload_mut().copy_from_slice(payload);
    packet.fill_checksum(&source, &destination);
    match (source, destination) {
        (IpAddress::Ipv4(src), IpAddress::Ipv4(dst)) => {
            ipv4(params, src, dst, IpProtocol::Udp, &bytes)
        }
        (IpAddress::Ipv6(src), IpAddress::Ipv6(dst)) => {
            ipv6(params, src, dst, IpProtocol::Udp, &bytes)
        }
        _ => panic!("address families must match"),
    }
}

fn echo(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 8 + payload.len()];
    let mut packet = Icmpv4Packet::new_unchecked(&mut bytes);
    packet.set_msg_type(Icmpv4Message::EchoRequest);
    packet.set_msg_code(0);
    packet.set_echo_ident(0x1234);
    packet.set_echo_seq_no(7);
    packet.data_mut().copy_from_slice(payload);
    packet.fill_checksum();
    bytes
}

fn run_mapped_udp_family(host: IpAddr) {
    let (thread, driver) = DriverThread::new();
    let mut p = params();
    p.allow_host_local_access = false;
    let source: IpAddress = if host.is_ipv4() {
        p.client_ip.into()
    } else {
        "fe80::2".parse::<Ipv6Address>().unwrap().into()
    };
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    let server = UdpSocket::bind(SocketAddr::new(host, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let dst: IpAddress = stack.create_virtual_address(host).unwrap().into();
    let wake = WakeChannel::new();
    for data in [&b"first"[..], &b"second"[..]] {
        let req = udp(
            &p,
            source,
            dst,
            40123,
            server.local_addr().unwrap().port(),
            data,
        );
        stack
            .access(&mut client)
            .send(&req, &ChecksumState::NONE)
            .unwrap();
        let mut actual = [0; 64];
        let (len, remote) = server.recv_from(&mut actual).unwrap();
        assert_eq!(&actual[..len], data);
        wake.poll(&mut stack, &mut client);
        server.send_to(data, remote).unwrap();
        wake.wait_for_packet(&mut stack, &mut client, |_| true);
        let frame = EthernetFrame::new_checked(&client.received_packets[0]).unwrap();
        let (act_src, act_dst, payload) = if host.is_ipv4() {
            let ip = Ipv4Packet::new_checked(frame.payload()).unwrap();
            (
                IpAddress::from(ip.src_addr()),
                IpAddress::from(ip.dst_addr()),
                ip.payload().to_vec(),
            )
        } else {
            let ip = Ipv6Packet::new_checked(frame.payload()).unwrap();
            (
                IpAddress::from(ip.src_addr()),
                IpAddress::from(ip.dst_addr()),
                ip.payload().to_vec(),
            )
        };
        assert_eq!((act_src, act_dst), (dst, source));
        let reply = UdpPacket::new_checked(&payload).unwrap();
        assert_eq!((reply.dst_port(), reply.payload()), (40123, data));
        assert!(reply.verify_checksum(&act_src, &act_dst));
        client.received_packets.clear();
    }
    stack.clear_local_addr_map();
    assert!(stack.create_virtual_address(host).is_some());
    drop((stack, client));
    thread.join();
}

fn assert_gateway_echo_reply(p: &ConsommeParams, bytes: &[u8], payload: &[u8]) {
    let frame = EthernetFrame::new_checked(bytes).unwrap();
    let ip = Ipv4Packet::new_checked(frame.payload()).unwrap();
    let pkt = Icmpv4Packet::new_checked(ip.payload()).unwrap();
    assert_eq!(
        (frame.dst_addr(), ip.src_addr(), ip.dst_addr()),
        (p.client_mac, p.gateway_ip, p.client_ip)
    );
    assert!(ip.verify_checksum() && pkt.verify_checksum());
    assert_eq!(
        (pkt.msg_type(), pkt.echo_ident(), pkt.echo_seq_no()),
        (Icmpv4Message::EchoReply, 0x1234, 7)
    );
    assert_eq!(pkt.data(), payload);
}

// Test: Ping the gateway with empty, ordinary, and MTU-boundary payloads.
// Expected: Replies swap addresses, match data/IDs, and have valid checksums.
#[pal_async::async_test]
async fn gateway_echo_replies_preserve_wire_data_at_mtu_boundary(driver: DefaultDriver) {
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    for length in [0, 1, 128, MIN_MTU - 14 - 20 - 8] {
        let payload = vec![0x5a; length];
        let req = ipv4(
            &p,
            p.client_ip,
            p.gateway_ip,
            IpProtocol::Icmp,
            &echo(&payload),
        );
        stack
            .access(&mut client)
            .send(&req, &ChecksumState::NONE)
            .unwrap();
        assert_eq!(client.received_packets.len(), 1);
        assert_gateway_echo_reply(&p, &client.received_packets.pop().unwrap(), &payload);
    }
}

// Test: Send short, oversized, and non-request ICMP packets to the gateway.
// Expected: Bad lengths return MalformedPacket; echo replies emit no reply.
#[pal_async::async_test]
async fn gateway_icmp_validates_lengths_and_ignores_non_requests(driver: DefaultDriver) {
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    for payload in (0..8).map(|n| vec![0; n]).chain([echo(&vec![0; MIN_MTU])]) {
        let bytes = ipv4(&p, p.client_ip, p.gateway_ip, IpProtocol::Icmp, &payload);
        let res = stack.access(&mut client).send(&bytes, &ChecksumState::NONE);
        assert!(matches!(res, Err(DropReason::MalformedPacket)));
    }
    let mut reply = echo(b"reply");
    let mut pkt = Icmpv4Packet::new_unchecked(&mut reply);
    pkt.set_msg_type(Icmpv4Message::EchoReply);
    pkt.fill_checksum();
    let bytes = ipv4(&p, p.client_ip, p.gateway_ip, IpProtocol::Icmp, &reply);
    stack
        .access(&mut client)
        .send(&bytes, &ChecksumState::NONE)
        .unwrap();
    assert!(client.received_packets.is_empty());
}

// Test: Round-trip virtual-mapped UDP over both IPv4 and IPv6 loopback.
// Expected: Virtual source, guest port, payload, and checksum stay exact.
#[test]
fn mapped_udp_connections_round_trip_both_address_families() {
    for host in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        run_mapped_udp_family(host);
    }
}

#[cfg(target_os = "linux")]
fn assert_gso_roundtrip(
    stack: &mut Consomme,
    client: &mut TestClient,
    p: &ConsommeParams,
    server: &UdpSocket,
    seg: Option<u16>,
    data: &[u8],
) {
    let port = server.local_addr().unwrap().port();
    let req = udp(
        p,
        p.client_ip.into(),
        IpAddress::Ipv4(Ipv4Addr::LOCALHOST),
        40123,
        port,
        data,
    );
    let csum = ChecksumState {
        gso: seg,
        ..ChecksumState::NONE
    };
    stack.access(client).send(&req, &csum).unwrap();
    let exp = seg.map_or(data.len(), usize::from);
    let mut received = Vec::new();
    while received.len() < data.len() {
        let mut bytes = [0; 64];
        let n = server.recv(&mut bytes).unwrap();
        assert_eq!(n, exp.min(data.len() - received.len()));
        received.extend_from_slice(&bytes[..n]);
    }
    assert_eq!(received, data);
}

fn assert_udp4_packet(bytes: &[u8], src_port: u16, dst_port: u16, payload: &[u8]) {
    let eth = EthernetFrame::new_checked(bytes).unwrap();
    let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
    let pkt = UdpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(
        (pkt.src_port(), pkt.dst_port(), pkt.payload()),
        (src_port, dst_port, payload)
    );
}

fn assert_unbind_ipv4_only(stack: &mut Consomme, client: &mut TestClient, port: u16) {
    let mut c = stack.access(client);
    assert!(matches!(
        c.unbind_udp_port(IpVersion::Ipv6, port),
        Err(BindError::PortNotBound)
    ));
    c.unbind_udp_port(IpVersion::Ipv4, port).unwrap();
    assert!(matches!(
        c.unbind_udp_port(IpVersion::Ipv4, port),
        Err(BindError::PortNotBound)
    ));
}

// Test: Send guest UDP to its own host forwarding listener and unbind ports.
// Expected: Loopback preserves guest source port; unbind enforces family/state.
#[test]
fn udp_forwarding_loopback_preserves_the_guest_source_port() {
    let (thread, driver) = DriverThread::new();
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().into();
    stack
        .access(&mut client)
        .bind_udp_port(listener, 7777)
        .unwrap();
    let virt = stack
        .create_virtual_address(Ipv4Addr::LOCALHOST.into())
        .unwrap();
    let wake = WakeChannel::new();
    wake.poll(&mut stack, &mut client);
    let req = udp(&p, p.client_ip.into(), virt.into(), 40123, 7777, b"self");
    stack
        .access(&mut client)
        .send(&req, &ChecksumState::NONE)
        .unwrap();
    wake.wait_for_packet(&mut stack, &mut client, |_| true);
    assert_udp4_packet(&client.received_packets[0], 40123, 7777, b"self");
    assert_unbind_ipv4_only(&mut stack, &mut client, 7777);
    drop((stack, client));
    thread.join();
}

// IGNORED: UDP_SEGMENT is set with a two-byte option, but Linux requires an
//       integer socket option. Consomme returns EINVAL; a four-byte option
//       succeeds on the same kernel.
//
// Test: Change Linux UDP GSO segment sizes and then clear GSO segmentation.
// Expected: Host receives segmented datagrams then a single plain datagram.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "product bug: UDP_SEGMENT setsockopt uses u16 instead of an integer"]
fn udp_gso_changes_and_clears_socket_segmentation() {
    let (thread, driver) = DriverThread::new();
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    for (seg, data) in [
        (Some(16), vec![0x55; 35]),
        (Some(8), vec![0x66; 17]),
        (None, b"plain".to_vec()),
    ] {
        assert_gso_roundtrip(&mut stack, &mut client, &p, &server, seg, &data);
    }
    drop((stack, client));
    thread.join();
}

#[path = "dns_behavior.rs"]
mod dns_behavior;

#[cfg(target_os = "linux")]
#[path = "driver_behavior.rs"]
mod driver_behavior;

// Test: Apply valid and invalid CIDRs, then ping each configured gateway.
// Expected: Echo replies use the configured subnet and bad CIDRs return err.
#[pal_async::async_test]
async fn cidr_configuration_controls_gateway_echo_addressing(driver: DefaultDriver) {
    for (cidr, gateway, guest) in [
        ("192.0.2.0/24", "192.0.2.1", "192.0.2.2"),
        ("10.31.52.9/16", "10.31.0.1", "10.31.0.2"),
    ] {
        let mut p = params();
        p.set_cidr(cidr).unwrap();
        let e1 = p.set_cidr("not-an-ip/24").unwrap_err().to_string();
        let e2 = p.set_cidr("10.0.0.0/33").unwrap_err().to_string();
        assert!(e1.contains("invalid") && e2.contains("invalid"));
        let (gw, cl) = (gateway.parse().unwrap(), guest.parse().unwrap());
        let frame = ipv4(&p, cl, gw, IpProtocol::Icmp, &echo(b"cidr"));
        let mut stack = Consomme::new(p);
        let mut client = TestClient::new(driver.clone());
        stack
            .access(&mut client)
            .send(&frame, &ChecksumState::NONE)
            .unwrap();
        let eth = EthernetFrame::new_checked(&client.received_packets[0]).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        assert_eq!((ip.src_addr(), ip.dst_addr()), (gw, cl));
        assert_eq!(
            Icmpv4Packet::new_checked(ip.payload()).unwrap().data(),
            b"cidr"
        );
    }
}

// Test: Exhaust a /30 virtual-address pool, clear it, and switch to /29.
// Expected: /30 returns None; clearing on /29 allocates a stable address.
#[test]
fn subnet_reconfiguration_recovers_from_virtual_address_exhaustion() {
    let mut p = params();
    p.set_cidr("192.0.2.0/30").unwrap();
    let mut stack = Consomme::new(p);
    assert_eq!(
        stack.create_virtual_address(Ipv4Addr::LOCALHOST.into()),
        None
    );
    stack.params_mut().set_cidr("192.0.2.0/29").unwrap();
    stack.clear_local_addr_map();
    let addr = stack
        .create_virtual_address(Ipv4Addr::LOCALHOST.into())
        .unwrap();
    assert_eq!(addr, "192.0.2.6".parse::<IpAddr>().unwrap());
    assert_eq!(
        stack.create_virtual_address(Ipv4Addr::LOCALHOST.into()),
        Some(addr)
    );
}

// Test: Submit truncated and inconsistent IPv4 Ethernet frames.
// Expected: Public send returns exact DropReason with zero replies emitted.
#[pal_async::async_test]
async fn malformed_ipv4_frames_are_rejected_at_the_public_boundary(driver: DefaultDriver) {
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    for (offset, value, is_len_mismatch) in [
        (0, 0x65, false),
        (0, 0x46, false),
        (2, 0xff, true),
        (3, 10, false),
    ] {
        let mut frame = ipv4(&p, p.client_ip, p.gateway_ip, IpProtocol::Icmp, &[]);
        frame[14 + offset] = value;
        let res = stack.access(&mut client).send(&frame, &ChecksumState::NONE);
        assert!(if is_len_mismatch {
            matches!(res, Err(DropReason::IpLengthMismatch))
        } else {
            matches!(res, Err(DropReason::MalformedPacket))
        });
    }
    assert!(client.received_packets.is_empty());
}

// Test: Submit truncated, bad-version, and unsupported IPv6 Ethernet frames.
// Expected: Public send returns exact DropReason with zero replies emitted.
#[pal_async::async_test]
async fn malformed_ipv6_frames_are_rejected_at_the_public_boundary(driver: DefaultDriver) {
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = TestClient::new(driver);
    let (src, dst) = ("fe80::2".parse().unwrap(), p.gateway_link_local_ipv6);
    for (offset, value) in [(0, 0x40), (4, 1)] {
        let mut frame = ipv6(&p, src, dst, IpProtocol::Icmpv6, &[128, 0, 0, 0]);
        frame[14 + offset] = value;
        let res = stack.access(&mut client).send(&frame, &ChecksumState::NONE);
        assert!(matches!(res, Err(DropReason::MalformedPacket)));
    }
    let bad_proto = ipv6(&p, src, dst, IpProtocol::Unknown(253), &[128, 0, 0, 0]);
    let bad_icmp = ipv6(&p, src, dst, IpProtocol::Icmpv6, &[128, 0, 0, 0]);
    let r1 = stack
        .access(&mut client)
        .send(&bad_proto, &ChecksumState::NONE);
    let r2 = stack
        .access(&mut client)
        .send(&bad_icmp, &ChecksumState::NONE);
    assert!(matches!(r1, Err(DropReason::UnsupportedIpProtocol(_))));
    assert!(matches!(r2, Err(DropReason::UnsupportedIcmpv6(_))));
    assert!(client.received_packets.is_empty());
}
