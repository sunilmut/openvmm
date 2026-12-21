// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! External port-request channel and resource resolver tests.

use super::*;
use crate::resolver::ConsommeResolver;
use crate::resolver::ResolveConsommeError;
use net_backend::resolve::ResolveEndpointParams;
use test_with_tracing::test;
use vm_resource::ResolveResource;

fn config(
    protocol: HostPortProtocol,
    address: IpAddr,
    guest_port: u16,
    host_port: HostPort,
) -> HostPortConfig {
    HostPortConfig {
        protocol,
        host_address: Some(address.into()),
        host_port,
        guest_port,
    }
}

fn resolve_input() -> ResolveEndpointParams {
    ResolveEndpointParams {
        mac_address: "02:00:00:00:00:02".parse().unwrap(),
    }
}

fn resource() -> ConsommeHandle {
    ConsommeHandle {
        cidr: None,
        params: Default::default(),
        ports: Vec::new(),
        internal_dns: false,
        recv: None,
    }
}

async fn assert_channel_bind_unbind(
    active: &mut dyn Queue,
    pool: &mut Bufs,
    sender: &mesh::Sender<ConsommeRequest>,
    protocol: HostPortProtocol,
    address: IpAddr,
) {
    let (notify, port) = mesh::oneshot();
    let bind = config(protocol.clone(), address, 8080, HostPort::Dynamic(notify));
    run(
        active,
        pool,
        sender.call_failable(ConsommeRequest::Bind, bind),
    )
    .await
    .unwrap();
    let port = port.await.unwrap();
    assert_ne!(port, 0);
    let ip_proto = IpProtocol::from(protocol.clone());
    assert_eq!(
        create_bound_socket(&ip_proto, Some(address), port)
            .unwrap_err()
            .kind(),
        ErrorKind::AddrInUse
    );
    let unbind = config(protocol, address, 8080, HostPort::Fixed(port));
    run(
        active,
        pool,
        sender.call_failable(ConsommeRequest::Unbind, unbind),
    )
    .await
    .unwrap();
    assert!(create_bound_socket(&ip_proto, Some(address), port).is_ok());
}

fn handle_with_overrides(
    receiver: mesh::Receiver<ConsommeRequest>,
) -> (
    ConsommeHandle,
    mesh::OneshotReceiver<u16>,
    mesh::OneshotReceiver<u16>,
) {
    let (tcp_notify, tcp_port) = mesh::oneshot();
    let (udp_notify, udp_port) = mesh::oneshot();
    let mut handle = resource();
    handle.cidr = Some("192.0.2.0/24".into());
    handle.params.client_ip = Some(Ipv4Addr::new(192, 0, 2, 33));
    handle.params.gateway_ip = Some(Ipv4Addr::new(192, 0, 2, 9));
    handle.params.net_mask = Some(Ipv4Addr::new(255, 255, 255, 0));
    handle.recv = Some(receiver);
    handle.ports = vec![
        config(
            HostPortProtocol::Tcp,
            Ipv4Addr::LOCALHOST.into(),
            8080,
            HostPort::Dynamic(tcp_notify),
        ),
        config(
            HostPortProtocol::Udp,
            Ipv6Addr::LOCALHOST.into(),
            8081,
            HostPort::Dynamic(udp_notify),
        ),
    ];
    (handle, tcp_port, udp_port)
}

// Test: Forward TCP and UDP ports over the external request channel.
// Expected: Both IPv4 and IPv6 sockets bind and release cleanly on unbind.
#[pal_async::async_test]
async fn port_requests_bind_and_unbind_all_families(driver: DefaultDriver) {
    let (sender, receiver) = mesh::channel();
    let mut endpoint = ConsommeEndpoint::new_with_port_channel(params(), Vec::new(), receiver);
    let mut active = queue(&mut endpoint, &driver).await;
    let mut pool = pool();
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    for (proto, addr) in [
        (HostPortProtocol::Tcp, v4),
        (HostPortProtocol::Udp, v4),
        (HostPortProtocol::Tcp, v6),
        (HostPortProtocol::Udp, v6),
    ] {
        assert_channel_bind_unbind(&mut *active, &mut pool, &sender, proto, addr).await;
    }
    drop(active);
    endpoint.stop().await;
}

// Test: Queue a virtual-address RPC across a queue teardown and restart.
// Expected: Pending RPC completes with a 10.0.0.x address after restart.
#[pal_async::async_test]
async fn pending_port_channel_rpc_survives_queue_restart(driver: DefaultDriver) {
    let (sender, receiver) = mesh::channel();
    let mut endpoint = ConsommeEndpoint::new_with_port_channel(params(), Vec::new(), receiver);
    let active = queue(&mut endpoint, &driver).await;
    let mut pool = pool();
    let pending = sender.call_failable(
        ConsommeRequest::CreateVirtualAddress,
        HostIpAddress::Ipv4(Ipv4Addr::LOCALHOST),
    );
    drop(active);
    let mut active = queue(&mut endpoint, &driver).await;
    let mapping = run(&mut *active, &mut pool, pending).await.unwrap();
    let IpAddr::V4(v4) = IpAddr::from(mapping) else {
        panic!("expected IPv4 mapping");
    };
    assert_eq!(v4.octets()[..3], [10, 0, 0]);
    drop(sender);
    let _ = active.poll_ready(&mut Context::from_waker(Waker::noop()), &mut pool);
    drop(active);
    endpoint.stop().await;
}

async fn assert_port_request_err(
    active: &mut dyn Queue,
    pool: &mut Bufs,
    sender: &mesh::Sender<ConsommeRequest>,
    is_bind: bool,
    cfg: HostPortConfig,
    expected: &str,
) {
    let req = if is_bind {
        sender.call_failable(ConsommeRequest::Bind, cfg)
    } else {
        sender.call_failable(ConsommeRequest::Unbind, cfg)
    };
    let err = run(active, pool, req).await.unwrap_err();
    assert!(format!("{err:#}").contains(expected), "unexpected: {err:#}");
}

async fn add_dns_via_channel(
    active: &mut dyn Queue,
    pool: &mut Bufs,
    sender: &mesh::Sender<ConsommeRequest>,
    name: &str,
    address: Ipv4Addr,
) -> Result<(), RpcError<mesh::error::RemoteError>> {
    let cfg = DnsRecordConfig {
        name: name.into(),
        address,
    };
    run(
        active,
        pool,
        sender.call_failable(ConsommeRequest::AddDnsRecord, cfg),
    )
    .await
}

fn assert_ports_in_use(tcp_port: u16, udp_port: u16) {
    let tcp_err = TcpListener::bind((Ipv4Addr::LOCALHOST, tcp_port)).unwrap_err();
    let udp_err = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, udp_port)).unwrap_err();
    assert_eq!(tcp_err.kind(), ErrorKind::AddrInUse);
    assert_eq!(udp_err.kind(), ErrorKind::AddrInUse);
}

fn port_error_cases(busy: u16) -> [(bool, HostPortProtocol, u16, u16, &'static str); 4] {
    [
        (
            true,
            HostPortProtocol::Tcp,
            0,
            0,
            "guest_port must be non-zero",
        ),
        (
            true,
            HostPortProtocol::Tcp,
            8080,
            0,
            "host_port must be non-zero",
        ),
        (
            false,
            HostPortProtocol::Udp,
            9999,
            1,
            "failed to unbind port",
        ),
        (
            true,
            HostPortProtocol::Tcp,
            8080,
            busy,
            "failed to create and bind socket",
        ),
    ]
}

// Test: Send invalid ports, missing unbind, and occupied-port bind requests.
// Expected: Failable RPC callers receive contextual errors for every failure.
#[pal_async::async_test]
async fn port_request_errors_are_returned_to_the_caller(driver: DefaultDriver) {
    let (sender, receiver) = mesh::channel();
    let mut endpoint = ConsommeEndpoint::new_with_port_channel(params(), Vec::new(), receiver);
    let mut active = queue(&mut endpoint, &driver).await;
    let mut pool = pool();
    let lo: IpAddr = Ipv4Addr::LOCALHOST.into();
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let busy = occupied.local_addr().unwrap().port();
    for (is_bind, proto, guest, host, expected) in port_error_cases(busy) {
        let cfg = config(proto, lo, guest, HostPort::Fixed(host));
        assert_port_request_err(&mut *active, &mut pool, &sender, is_bind, cfg, expected).await;
    }
}

// Test: Submit invalid then valid static DNS records over the request channel.
// Expected: Invalid name reports an error; valid record answers guest wire DNS.
#[pal_async::async_test]
async fn static_dns_requests_recover_after_an_invalid_name(driver: DefaultDriver) {
    let params = params();
    let (sender, receiver) = mesh::channel();
    let mut endpoint =
        ConsommeEndpoint::new_with_port_channel(params.clone(), Vec::new(), receiver);
    let mut active = queue(&mut endpoint, &driver).await;
    let mut pool = pool();
    let err = add_dns_via_channel(&mut *active, &mut pool, &sender, "", Ipv4Addr::LOCALHOST)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("query name"));
    let ip = Ipv4Addr::new(192, 0, 2, 8);
    add_dns_via_channel(&mut *active, &mut pool, &sender, "local.test", ip)
        .await
        .unwrap();
    active.rx_avail(&mut pool, &[RxId(0)]);
    let query = dns_query_local_test([0x56, 0x78]);
    let frame = udp(&params, params.gateway_ip, 53, &query);
    send(&mut *active, &mut pool, &frame, 0);
    let reply = receive(&mut *active, &mut pool, RxId(0));
    assert_dns_a_reply(&reply, [0x56, 0x78], [192, 0, 2, 8]);
}

// Test: Resolve an endpoint with explicit addressing and initial port forwards.
// Expected: ARP uses configured MAC/IP; initial ports stay bound until unbind.
#[pal_async::async_test]
async fn resolver_applies_address_overrides_and_initial_forwards(driver: DefaultDriver) {
    let (sender, receiver) = mesh::channel();
    let (handle, tcp_port, udp_port) = handle_with_overrides(receiver);
    let mut endpoint = ConsommeResolver.resolve(handle, resolve_input()).unwrap().0;
    let (tcp_port, udp_port) = (tcp_port.await.unwrap(), udp_port.await.unwrap());
    let mut active = queue(&mut *endpoint, &driver).await;
    assert_ports_in_use(tcp_port, udp_port);
    let mut expected = params();
    expected.client_mac.0 = [2, 0, 0, 0, 0, 2];
    expected.client_ip = Ipv4Addr::new(192, 0, 2, 33);
    expected.gateway_ip = Ipv4Addr::new(192, 0, 2, 9);
    let mut pool = pool();
    active.rx_avail(&mut pool, &[RxId(0)]);
    send(&mut *active, &mut pool, &arp(&expected, false), 0);
    assert_eq!(
        receive(&mut *active, &mut pool, RxId(0)),
        arp(&expected, true)
    );
    let lo: IpAddr = Ipv4Addr::LOCALHOST.into();
    let unbind = config(HostPortProtocol::Tcp, lo, 8080, HostPort::Fixed(tcp_port));
    let rpc = sender.call_failable(ConsommeRequest::Unbind, unbind);
    run(&mut *active, &mut pool, rpc).await.unwrap();
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, tcp_port)).is_ok());
    drop(active);
    endpoint.stop().await;
    drop(endpoint);
    assert!(std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, udp_port)).is_ok());
}

// Test: Resolve malformed CIDR and an initial forward on an occupied host port.
// Expected: Typed errors distinguish InvalidCidr from AddrInUse SocketCreation.
#[test]
fn resolver_reports_invalid_cidr_and_occupied_host_port() {
    let mut handle = resource();
    handle.cidr = Some("not-a-cidr".into());
    assert!(matches!(
        ConsommeResolver.resolve(handle, resolve_input()),
        Err(ResolveConsommeError::InvalidCidr(_))
    ));
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut handle = resource();
    handle.ports.push(config(
        HostPortProtocol::Tcp,
        Ipv4Addr::LOCALHOST.into(),
        8080,
        HostPort::Fixed(occupied.local_addr().unwrap().port()),
    ));
    assert!(matches!(
        ConsommeResolver.resolve(handle, resolve_input()),
        Err(ResolveConsommeError::SocketCreation { source, .. })
            if source.kind() == ErrorKind::AddrInUse
    ));
}
