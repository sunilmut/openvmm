// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests of the UDP active-flow limit.

use super::*;
use crate::limits::DEFAULT_MAX_ACTIVE_UDP_FLOWS;
use crate::limits::FlowLimits;
use test_with_tracing::test;

/// Creates a Consomme instance with the given UDP idle timeout and active-flow
/// limits.
fn create_consomme_with_flow_limits(timeout: Duration, flow_limits: FlowLimits) -> Consomme {
    let mut params = ConsommeParams::new().expect("Failed to create params");
    params.udp_timeout = timeout;
    params.flow_limits = flow_limits;
    Consomme::new(params)
}

/// Fills `consomme` with `count` active UDP flows that hold no host socket.
fn insert_socketless_flows(consomme: &mut Consomme, count: usize) {
    for port in (10000..).take(count) {
        consomme.udp.connections.insert(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), port)),
            UdpConnection {
                socket: None,
                host_port: 0,
                guest_mac: EthernetAddress([0, 0, 0, 0, 0, 1]),
                stats: Default::default(),
                recycle: false,
                last_activity: Instant::now(),
                gso_size: None,
            },
        );
    }
}

// Test: Fill a UDP budget, reject another source, expire one flow, and retry.
// Expected: Expiry releases its socket; admission recovers without disturbing a peer.
#[pal_async::async_test]
async fn test_udp_connection_limit_rejects_and_recovers(driver: DefaultDriver) {
    let driver = Arc::new(driver);
    let mut consomme = create_consomme_with_flow_limits(
        Duration::from_secs(30),
        FlowLimits {
            udp: Some(2),
            ..FlowLimits::default()
        },
    );
    consomme.params_mut().allow_host_local_access = true;
    let params = consomme.params_mut().clone();
    let mut client = TestClient::new(driver.clone());
    let packets = client.received_packets.clone();
    let host = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    host.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let destination = host.local_addr().unwrap();
    let mut access = consomme.access(&mut client);
    let mut incoming = [0; 64];
    let mut peers = Vec::new();
    for (port, payload) in [(10001, &b"first"[..]), (10002, &b"peer"[..])] {
        access
            .send(
                &guest_udp_packet(&params, port, destination, payload),
                &ChecksumState::NONE,
            )
            .unwrap();
        let (length, source) = host.recv_from(&mut incoming).unwrap();
        assert_eq!(&incoming[..length], payload);
        peers.push(source);
    }
    let third = guest_udp_packet(&params, 10003, destination, b"third");
    assert!(matches!(
        access.send(&third, &ChecksumState::NONE),
        Err(DropReason::UdpConnectionLimit)
    ));
    access
        .inner
        .udp
        .connections
        .get_mut(&SocketAddr::V4(SocketAddrV4::new(params.client_ip, 10001)))
        .unwrap()
        .last_activity = Instant::now() - Duration::from_secs(31);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    access.poll(&mut cx);
    let _released = UdpSocket::bind(peers[0]).expect("the expired flow must release its socket");

    access.send(&third, &ChecksumState::NONE).unwrap();
    let (length, _) = host.recv_from(&mut incoming).unwrap();
    assert_eq!(&incoming[..length], b"third");
    access
        .send(
            &guest_udp_packet(&params, 10002, destination, b"peer survives"),
            &ChecksumState::NONE,
        )
        .unwrap();
    let (length, source) = host.recv_from(&mut incoming).unwrap();
    assert_eq!(&incoming[..length], b"peer survives");
    assert_eq!(source, peers[1]);
    host.send_to(b"peer reply", source).unwrap();
    let frame = wait_for_udp_packet(&mut access, &packets, &driver).await;
    let ethernet = EthernetFrame::new_checked(&frame).unwrap();
    assert_eq!(ethernet.dst_addr(), params.client_mac);
    let ip = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
    assert_eq!(ip.dst_addr(), params.client_ip);
    assert!(ip.verify_checksum());
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(udp.dst_port(), 10002);
    assert_eq!(udp.src_port(), destination.port());
    assert_eq!(udp.payload(), b"peer reply");
    assert!(udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
    assert!(matches!(
        access.send(
            &guest_udp_packet(&params, 10004, destination, b"fourth"),
            &ChecksumState::NONE
        ),
        Err(DropReason::UdpConnectionLimit)
    ));
}

// Test: Fill bounded and unbounded UDP maps to the default 256-flow budget.
// Expected: Only the unbounded configuration admits another guest source.
#[pal_async::async_test]
async fn test_udp_unbounded_flow_limit_admits_beyond_default(driver: DefaultDriver) {
    let driver = Arc::new(driver);
    let new_flow = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 20000));

    let mut unbounded =
        create_consomme_with_flow_limits(Duration::from_secs(30), FlowLimits::UNBOUNDED);
    insert_socketless_flows(&mut unbounded, DEFAULT_MAX_ACTIVE_UDP_FLOWS);
    let mut client = TestClient::new(driver.clone());
    let mut access = unbounded.access(&mut client);
    access.get_or_insert(new_flow, None).unwrap();
    assert_eq!(
        access.udp_connection_count(),
        DEFAULT_MAX_ACTIVE_UDP_FLOWS + 1,
        "an unbounded UDP flow map must admit a flow beyond the default limit"
    );

    let mut bounded =
        create_consomme_with_flow_limits(Duration::from_secs(30), FlowLimits::default());
    insert_socketless_flows(&mut bounded, DEFAULT_MAX_ACTIVE_UDP_FLOWS);
    let mut client = TestClient::new(driver);
    let mut access = bounded.access(&mut client);
    assert!(matches!(
        access.get_or_insert(new_flow, None),
        Err(DropReason::UdpConnectionLimit)
    ));
    assert_eq!(access.udp_connection_count(), DEFAULT_MAX_ACTIVE_UDP_FLOWS);
}
