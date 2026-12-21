// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Driver registration fault, receive credit, and listener recovery tests.

use super::*;
use pal_async::fd::FdReadyDriver;
use pal_async::io_uring::IoUringDriver;
use pal_async::io_uring::NoIoUring;
use pal_async::timer::PolledTimer;
use pal_async::timer::TimerDriver;
use pal_async::wait::WaitDriver;
use smoltcp::wire::TcpControl;
use smoltcp::wire::TcpPacket;
use smoltcp::wire::TcpRepr;
use smoltcp::wire::TcpSeqNumber;
use std::io;
use std::io::Read;
use std::net::TcpListener;
use std::os::fd::RawFd;
use std::task::Poll;
use std::task::Waker;
use test_with_tracing::test;

struct SwitchableDriver {
    inner: DefaultDriver,
    fail_registration: bool,
}

impl FdReadyDriver for SwitchableDriver {
    type FdReady = <DefaultDriver as FdReadyDriver>::FdReady;
    fn new_fd_ready(&self, fd: RawFd) -> io::Result<Self::FdReady> {
        if self.fail_registration {
            Err(io::Error::other("injected driver registration failure"))
        } else {
            self.inner.new_fd_ready(fd)
        }
    }
}

impl TimerDriver for SwitchableDriver {
    type Timer = <DefaultDriver as TimerDriver>::Timer;
    fn new_timer(&self) -> Self::Timer {
        self.inner.new_timer()
    }
}

impl WaitDriver for SwitchableDriver {
    type Wait = <DefaultDriver as WaitDriver>::Wait;
    fn new_wait(&self, fd: RawFd, size: usize) -> io::Result<Self::Wait> {
        self.inner.new_wait(fd, size)
    }
}

impl IoUringDriver for SwitchableDriver {
    type Submitter = NoIoUring;
    fn io_uring_submitter(&self) -> Option<&Self::Submitter> {
        None
    }
}

struct CaptureClient {
    driver: SwitchableDriver,
    ready: bool,
    packets: Vec<(Vec<u8>, ChecksumState)>,
    rx_requests: usize,
}

impl CaptureClient {
    fn new(driver: DefaultDriver) -> Self {
        Self {
            driver: SwitchableDriver {
                inner: driver,
                fail_registration: false,
            },
            ready: true,
            packets: Vec::new(),
            rx_requests: 0,
        }
    }

    async fn receive(&mut self, stack: &mut Consomme) {
        let driver = self.driver.inner.clone();
        let wait = std::future::poll_fn(|cx| {
            stack.access(self).poll(cx);
            if self.packets.is_empty() {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        });
        let mut timer = PolledTimer::new(&driver);
        let timeout = timer.sleep(Duration::from_secs(3));
        assert!(
            matches!(
                futures::future::select(std::pin::pin!(wait), std::pin::pin!(timeout)).await,
                futures::future::Either::Left(_)
            ),
            "timed out waiting for a guest-visible packet"
        );
    }

    async fn drain_one_drop(&mut self, stack: &mut Consomme) {
        let driver = self.driver.inner.clone();
        let drained = std::future::poll_fn(|cx| {
            let before = self.rx_requests;
            stack.access(self).poll(cx);
            if self.rx_requests - before >= 2 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        let mut timer = PolledTimer::new(&driver);
        let timeout = timer.sleep(Duration::from_secs(3));
        assert!(matches!(
            futures::future::select(std::pin::pin!(drained), std::pin::pin!(timeout)).await,
            futures::future::Either::Left(_)
        ));
    }
}

impl Client for CaptureClient {
    fn driver(&self) -> &dyn Driver {
        &self.driver
    }
    fn recv(&mut self, bytes: &[u8], checksum: &ChecksumState) {
        self.packets.push((bytes.to_vec(), *checksum));
    }
    fn rx_mtu(&mut self) -> usize {
        self.rx_requests += 1;
        if self.ready { 1514 } else { 0 }
    }
    fn rx_checksum_supported(&self) -> bool {
        true
    }
}

fn tcp_syn(params: &ConsommeParams, port: u16) -> Vec<u8> {
    let destination: IpAddress = Ipv4Addr::LOCALHOST.into();
    let source = params.client_ip.into();
    let syn = TcpRepr {
        src_port: 40123,
        dst_port: port,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(1000),
        ack_number: None,
        window_len: 65535,
        window_scale: None,
        max_seg_size: Some(1460),
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let mut bytes = vec![0; syn.buffer_len()];
    syn.emit(
        &mut TcpPacket::new_unchecked(&mut bytes),
        &source,
        &destination,
        &ChecksumCapabilities::default(),
    );
    ipv4(
        params,
        params.client_ip,
        Ipv4Addr::LOCALHOST,
        IpProtocol::Tcp,
        &bytes,
    )
}

fn assert_tcp_reply(bytes: &[u8], expect_syn: bool, expect_rst: bool) {
    let eth = EthernetFrame::new_checked(bytes).unwrap();
    let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
    let pkt = TcpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(
        (pkt.syn(), pkt.rst(), pkt.ack()),
        (expect_syn, expect_rst, true)
    );
    assert_eq!(pkt.ack_number(), TcpSeqNumber(1001));
}

async fn run_receive_credit_case(driver: DefaultDriver, case: usize) {
    let mut p = params();
    p.client_ip_ipv6 = None;
    p.client_ip_ipv6_routable = None;
    let host = if case == 0 {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    };
    let guest = match case {
        0 => {
            p.set_cidr("192.0.2.0/30").unwrap();
            IpAddress::Ipv4(p.client_ip)
        }
        1 => {
            p.client_ip_ipv6 = Some("fe80::2".parse().unwrap());
            IpAddress::Ipv6(p.client_ip_ipv6.unwrap())
        }
        _ => {
            p.client_ip_ipv6_routable = Some("2001:db8::2".parse().unwrap());
            IpAddress::Ipv6(p.client_ip_ipv6_routable.unwrap())
        }
    };
    let socket = UdpSocket::bind((host, 0)).unwrap();
    let dst = socket.local_addr().unwrap();
    let sender = UdpSocket::bind((host, 0)).unwrap();
    let mut stack = Consomme::new(p.clone());
    let mut client = CaptureClient::new(driver);
    stack
        .access(&mut client)
        .bind_udp_port(socket.into(), 7777)
        .unwrap();
    sender.send_to(b"receive credit", dst).unwrap();
    client.ready = false;
    stack
        .access(&mut client)
        .poll(&mut Context::from_waker(Waker::noop()));
    assert!(client.packets.is_empty());
    client.ready = true;
    client.receive(&mut stack).await;
    let (bytes, csum) = &client.packets[0];
    let frame = EthernetFrame::new_checked(bytes).unwrap();
    let (src, act_dst, payload) = if case == 0 {
        let ip = Ipv4Packet::new_checked(frame.payload()).unwrap();
        assert!(ip.verify_checksum() && ip.src_addr() == p.gateway_ip);
        (
            IpAddress::Ipv4(ip.src_addr()),
            IpAddress::Ipv4(ip.dst_addr()),
            ip.payload(),
        )
    } else {
        let ip = Ipv6Packet::new_checked(frame.payload()).unwrap();
        (
            IpAddress::Ipv6(ip.src_addr()),
            IpAddress::Ipv6(ip.dst_addr()),
            ip.payload(),
        )
    };
    let pkt = UdpPacket::new_checked(payload).unwrap();
    assert_eq!(
        (act_dst, pkt.payload(), pkt.src_port(), pkt.dst_port()),
        (
            guest,
            &b"receive credit"[..],
            sender.local_addr().unwrap().port(),
            7777
        )
    );
    assert!(csum.udp && csum.partial && csum.ipv4 == (case == 0));
    assert_eq!(
        pkt.checksum(),
        smoltcp::wire::checksum::pseudo_header(
            &src,
            &act_dst,
            IpProtocol::Udp,
            payload.len().try_into().unwrap()
        )
    );
}

// Test: Forward host UDP under receive backpressure and IPv4/IPv6 fallbacks.
// Expected: Delivery waits for credit, uses reachable guest IP, sets offload.
#[pal_async::async_test]
async fn udp_forwarding_honors_receive_credit_and_guest_address_fallbacks(driver: DefaultDriver) {
    for case in 0..3 {
        run_receive_credit_case(driver.clone(), case).await;
    }
}

fn bind_local_pair(stack: &mut Consomme, client: &mut CaptureClient) -> (SocketAddr, SocketAddr) {
    let u_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let t_sock = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addrs = (u_sock.local_addr().unwrap(), t_sock.local_addr().unwrap());
    stack
        .access(client)
        .bind_udp_port(u_sock.into(), 7777)
        .unwrap();
    stack
        .access(client)
        .bind_tcp_port(t_sock.into(), 8888)
        .unwrap();
    addrs
}

fn rebind_local_pair(
    stack: &mut Consomme,
    client: &mut CaptureClient,
    u_addr: SocketAddr,
    t_addr: SocketAddr,
) {
    let u2 = UdpSocket::bind(u_addr).unwrap().into();
    let t2 = TcpListener::bind(t_addr).unwrap().into();
    stack.access(client).bind_udp_port(u2, 7777).unwrap();
    stack.access(client).bind_tcp_port(t2, 8888).unwrap();
}

fn assert_refresh_released(stack: &mut Consomme, client: &mut CaptureClient, req: &[u8]) {
    let mut c = stack.access(client);
    assert!(matches!(
        c.unbind_udp_port(IpVersion::Ipv4, 7777),
        Err(BindError::PortNotBound)
    ));
    assert!(matches!(
        c.unbind_tcp_port(IpVersion::Ipv4, 8888),
        Err(BindError::PortNotBound)
    ));
    assert!(matches!(
        c.send(req, &ChecksumState::NONE),
        Err(DropReason::Io(_))
    ));
}

fn udp_retry_server(p: &ConsommeParams) -> (UdpSocket, Vec<u8>) {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let req = udp(
        p,
        p.client_ip.into(),
        Ipv4Addr::LOCALHOST.into(),
        40123,
        port,
        b"retry",
    );
    (server, req)
}

// Test: Fail fd registration on driver refresh with live listeners and UDP.
// Expected: Listeners unbind cleanly, sends report Io, and recovery succeeds.
#[pal_async::async_test]
async fn driver_refresh_failures_release_listeners_and_allow_recovery(driver: DefaultDriver) {
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = CaptureClient::new(driver);
    let (u_addr, t_addr) = bind_local_pair(&mut stack, &mut client);
    let (server, req) = udp_retry_server(&p);
    let mut buf = [0; 32];
    stack
        .access(&mut client)
        .send(&req, &ChecksumState::NONE)
        .unwrap();
    assert_eq!(server.recv_from(&mut buf).unwrap().0, 5);
    client.driver.fail_registration = true;
    stack.access(&mut client).refresh_driver();
    assert_refresh_released(&mut stack, &mut client, &req);
    client.driver.fail_registration = false;
    rebind_local_pair(&mut stack, &mut client, u_addr, t_addr);
    stack
        .access(&mut client)
        .send(&req, &ChecksumState::NONE)
        .unwrap();
    let (len, _) = server.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"retry");
}

// Test: Fail initial TCP registration, retry SYN, then fail on refresh.
// Expected: First SYN returns Io, retry yields SYN-ACK, refresh closes peer.
#[pal_async::async_test]
async fn tcp_registration_failure_retries_and_refresh_closes_the_host_socket(
    driver: DefaultDriver,
) {
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = CaptureClient::new(driver);
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let frame = tcp_syn(&p, server.local_addr().unwrap().port());
    client.driver.fail_registration = true;
    let res = stack.access(&mut client).send(&frame, &ChecksumState::NONE);
    assert!(matches!(res, Err(DropReason::Io(_))) && client.packets.is_empty());
    client.driver.fail_registration = false;
    stack
        .access(&mut client)
        .send(&frame, &ChecksumState::NONE)
        .unwrap();
    client.receive(&mut stack).await;
    assert_tcp_reply(&client.packets[0].0, true, false);
    let (mut peer, _) = server.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    client.driver.fail_registration = true;
    stack.access(&mut client).refresh_driver();
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
}

// Test: Send TCP SYN to a closed port, then bind a listener and retry SYN.
// Expected: Closed port sends RST-ACK; retry on bound port gets SYN-ACK.
#[pal_async::async_test]
async fn refused_tcp_connections_reset_the_guest_and_allow_retry(driver: DefaultDriver) {
    let p = params();
    let mut stack = Consomme::new(p.clone());
    let mut client = CaptureClient::new(driver);
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = server.local_addr().unwrap();
    let frame = tcp_syn(&p, address.port());
    drop(server);
    stack
        .access(&mut client)
        .send(&frame, &ChecksumState::NONE)
        .unwrap();
    client.receive(&mut stack).await;
    assert_tcp_reply(&client.packets[0].0, false, true);
    client.packets.clear();
    let _server = TcpListener::bind(address).unwrap();
    stack
        .access(&mut client)
        .send(&frame, &ChecksumState::NONE)
        .unwrap();
    client.receive(&mut stack).await;
    assert_tcp_reply(&client.packets[0].0, true, false);
}

fn guest_routable_ipv6(mac: EthernetAddress) -> Ipv6Address {
    let mut octets = ConsommeParams::compute_link_local_address(mac).octets();
    octets[..8].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0]);
    Ipv6Address::from(octets)
}

fn assert_ipv6_udp_packet(bytes: &[u8], expected_dst: Ipv6Address, expected_payload: &[u8]) {
    let eth = EthernetFrame::new_checked(bytes).unwrap();
    let ip = Ipv6Packet::new_checked(eth.payload()).unwrap();
    let payload = UdpPacket::new_checked(ip.payload()).unwrap().payload();
    assert_eq!((ip.dst_addr(), payload), (expected_dst, expected_payload));
}

// Test: Forward IPv6 UDP before guest has an IP, learn IP, then send again.
// Expected: First datagram drops; second reaches learned guest address.
#[pal_async::async_test]
async fn udp_forwarding_recovers_after_learning_the_guest_ipv6_address(driver: DefaultDriver) {
    let mut p = params();
    (p.client_ip_ipv6, p.client_ip_ipv6_routable) = (None, None);
    let mut stack = Consomme::new(p.clone());
    let mut client = CaptureClient::new(driver);
    let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let dst = socket.local_addr().unwrap();
    let sender = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    stack
        .access(&mut client)
        .bind_udp_port(socket.into(), 7777)
        .unwrap();
    sender.send_to(b"before", dst).unwrap();
    client.drain_one_drop(&mut stack).await;
    assert!(client.packets.is_empty());
    let guest = guest_routable_ipv6(p.client_mac);
    let frame = ipv6(
        &p,
        guest,
        p.gateway_link_local_ipv6,
        IpProtocol::Unknown(253),
        &[],
    );
    let res = stack.access(&mut client).send(&frame, &ChecksumState::NONE);
    assert!(matches!(res, Err(DropReason::UnsupportedIpProtocol(_))));
    sender.send_to(b"after", dst).unwrap();
    client.receive(&mut stack).await;
    assert_eq!(client.packets.len(), 1);
    assert_ipv6_udp_packet(&client.packets[0].0, guest, b"after");
}

fn local_tcp_udp_pair() -> (socket2::Socket, socket2::Socket) {
    (
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().into(),
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().into(),
    )
}

// Test: Pass wrong socket type and fail fd registration on bind_tcp/udp_port.
// Expected: Errors return BindError::Io and leave guest port 7777 unbound.
#[pal_async::async_test]
async fn invalid_listener_sockets_and_driver_errors_do_not_reserve_guest_ports(
    driver: DefaultDriver,
) {
    let mut stack = Consomme::new(params());
    let mut client = CaptureClient::new(driver);
    let udp_for_tcp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().into();
    let r1 = stack.access(&mut client).bind_tcp_port(udp_for_tcp, 7777);
    assert!(matches!(r1, Err(BindError::Io(_))));
    client.driver.fail_registration = true;
    let (t_bad, u_bad) = local_tcp_udp_pair();
    let mut c = stack.access(&mut client);
    assert!(matches!(
        c.bind_tcp_port(t_bad, 7777),
        Err(BindError::Io(_))
    ));
    assert!(matches!(
        c.bind_udp_port(u_bad, 7777),
        Err(BindError::Io(_))
    ));
    client.driver.fail_registration = false;
    let (t_ok, u_ok) = local_tcp_udp_pair();
    let mut c = stack.access(&mut client);
    c.bind_tcp_port(t_ok, 7777).unwrap();
    c.bind_udp_port(u_ok, 7777).unwrap();
    c.unbind_tcp_port(IpVersion::Ipv4, 7777).unwrap();
    c.unbind_udp_port(IpVersion::Ipv4, 7777).unwrap();
}
