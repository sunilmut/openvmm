// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Static DNS-over-TCP, UDP DNS interception, and TCP validation unit tests.

use super::*;
use smoltcp::wire::TcpControl;
use smoltcp::wire::TcpPacket;
use smoltcp::wire::TcpRepr;
use smoltcp::wire::TcpSeqNumber;
use std::task::Waker;
use test_with_tracing::test;

struct GuestTcp {
    stack: Consomme,
    client: TestClient,
    params: ConsommeParams,
    source: IpAddress,
    destination: IpAddress,
    sequence: TcpSeqNumber,
    acknowledgement: Option<TcpSeqNumber>,
}

struct Reply {
    control: TcpControl,
    sequence: TcpSeqNumber,
    acknowledgement: Option<TcpSeqNumber>,
    payload: Vec<u8>,
}

impl GuestTcp {
    fn new(driver: DefaultDriver, ipv6: bool) -> Self {
        let params = params();
        let mut stack = Consomme::new(params.clone());
        stack
            .add_dns_record(StaticDnsRecord::A([192, 0, 2, 55]), "guest.test")
            .unwrap();
        let (source, destination) = if ipv6 {
            (
                IpAddress::Ipv6("fe80::2".parse().unwrap()),
                IpAddress::Ipv6(params.gateway_link_local_ipv6),
            )
        } else {
            (params.client_ip.into(), params.gateway_ip.into())
        };
        Self {
            stack,
            client: TestClient::new(driver),
            params,
            source,
            destination,
            sequence: TcpSeqNumber(1000),
            acknowledgement: None,
        }
    }

    fn send_with_scale(
        &mut self,
        control: TcpControl,
        payload: &[u8],
        scale: Option<u8>,
    ) -> Result<(), DropReason> {
        let tcp = TcpRepr {
            src_port: 40123,
            dst_port: 53,
            control,
            seq_number: self.sequence,
            ack_number: self.acknowledgement,
            window_len: 65535,
            window_scale: scale,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload,
        };
        let mut bytes = vec![0; tcp.buffer_len()];
        tcp.emit(
            &mut TcpPacket::new_unchecked(&mut bytes),
            &self.source,
            &self.destination,
            &ChecksumCapabilities::default(),
        );
        let frame = match (self.source, self.destination) {
            (IpAddress::Ipv4(src), IpAddress::Ipv4(dst)) => {
                ipv4(&self.params, src, dst, IpProtocol::Tcp, &bytes)
            }
            (IpAddress::Ipv6(src), IpAddress::Ipv6(dst)) => {
                ipv6(&self.params, src, dst, IpProtocol::Tcp, &bytes)
            }
            _ => unreachable!(),
        };
        self.stack
            .access(&mut self.client)
            .send(&frame, &ChecksumState::NONE)?;
        self.sequence +=
            payload.len() + usize::from(matches!(control, TcpControl::Syn | TcpControl::Fin));
        Ok(())
    }

    fn send(&mut self, control: TcpControl, payload: &[u8]) {
        self.send_with_scale(control, payload, None).unwrap();
    }

    fn replies(&mut self) -> Vec<Reply> {
        std::mem::take(&mut self.client.received_packets)
            .into_iter()
            .map(|bytes| {
                let frame = EthernetFrame::new_checked(&bytes).unwrap();
                let payload = if frame.ethertype() == EthernetProtocol::Ipv4 {
                    Ipv4Packet::new_checked(frame.payload()).unwrap().payload()
                } else {
                    Ipv6Packet::new_checked(frame.payload()).unwrap().payload()
                };
                let packet = TcpPacket::new_checked(payload).unwrap();
                let reply = TcpRepr::parse(
                    &packet,
                    &self.destination,
                    &self.source,
                    &ChecksumCapabilities::default(),
                )
                .unwrap();
                assert_eq!((reply.src_port, reply.dst_port), (53, 40123));
                Reply {
                    control: reply.control,
                    sequence: reply.seq_number,
                    acknowledgement: reply.ack_number,
                    payload: reply.payload.to_vec(),
                }
            })
            .collect()
    }

    fn establish(&mut self) {
        self.send_with_scale(TcpControl::Syn, &[], Some(7)).unwrap();
        let replies = self.replies();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].control, TcpControl::Syn);
        assert_eq!(replies[0].acknowledgement, Some(self.sequence));
        self.acknowledgement = Some(replies[0].sequence + 1);
        self.send(TcpControl::None, &[]);
        self.replies();
    }

    fn poll(&mut self) -> Vec<Reply> {
        self.stack
            .access(&mut self.client)
            .poll(&mut Context::from_waker(Waker::noop()));
        self.replies()
    }
}

fn query(id: u16, name: &str) -> Vec<u8> {
    let mut bytes = vec![0; 12];
    bytes[..2].copy_from_slice(&id.to_be_bytes());
    bytes[2] = 1;
    bytes[5] = 1;
    for label in name.split('.') {
        bytes.push(label.len().try_into().unwrap());
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
    bytes
}

fn framed_query(id: u16, name: &str) -> Vec<u8> {
    let q = query(id, name);
    let mut framed = u16::try_from(q.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    framed
}

fn send_and_collect_dns_reply(flow: &mut GuestTcp, id: u16) -> Vec<u8> {
    let framed = framed_query(id, "guest.test");
    flow.send(TcpControl::None, &framed[..1]);
    assert!(flow.poll().iter().all(|r| r.payload.is_empty()));
    flow.send(TcpControl::None, &framed[1..]);
    let replies = flow.poll();
    assert!(
        replies
            .iter()
            .all(|r| r.acknowledgement == Some(flow.sequence))
    );
    replies.into_iter().flat_map(|r| r.payload).collect()
}

fn inject_tcp_validation_case(flow: &mut GuestTcp, case: usize) {
    let seq = flow.sequence;
    let ack = flow.acknowledgement;
    match case {
        0 => {
            flow.acknowledgement = None;
            assert!(matches!(
                flow.send_with_scale(TcpControl::None, &[], None),
                Err(DropReason::BadTcpState(_))
            ));
            assert!(flow.replies().is_empty());
        }
        1 => {
            flow.acknowledgement = Some(ack.unwrap() + 100);
            assert!(matches!(
                flow.send_with_scale(TcpControl::None, &[], None),
                Err(DropReason::BadTcpState(_))
            ));
            assert_eq!(flow.replies()[0].acknowledgement, Some(seq));
        }
        2 => {
            flow.sequence = seq - 20;
            assert!(matches!(
                flow.send_with_scale(TcpControl::None, b"old", None),
                Err(DropReason::BadTcpState(_))
            ));
            assert_eq!(flow.replies()[0].acknowledgement, Some(seq));
        }
        3 => {
            flow.send(TcpControl::Syn, &[]);
            assert_eq!(flow.replies()[0].acknowledgement, Some(seq));
        }
        _ => {
            flow.sequence = seq + 1;
            flow.send(TcpControl::Rst, &[]);
            assert_eq!(flow.replies()[0].acknowledgement, Some(seq));
        }
    }
    flow.sequence = seq;
    flow.acknowledgement = ack;
}

fn assert_udp_static_dns(flow: &mut GuestTcp, v6: bool, destination: IpAddress) {
    let frame = udp(
        &flow.params,
        flow.source,
        destination,
        40123,
        53,
        &query(0x6789, "guest.test"),
    );
    flow.stack
        .access(&mut flow.client)
        .send(&frame, &ChecksumState::NONE)
        .unwrap();
    assert_eq!(flow.client.received_packets.len(), 1);
    let eth = EthernetFrame::new_checked(&flow.client.received_packets[0]).unwrap();
    let (src, dst, bytes) = if v6 {
        let ip = Ipv6Packet::new_checked(eth.payload()).unwrap();
        (
            IpAddress::Ipv6(ip.src_addr()),
            IpAddress::Ipv6(ip.dst_addr()),
            ip.payload(),
        )
    } else {
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        assert!(ip.verify_checksum());
        (
            IpAddress::Ipv4(ip.src_addr()),
            IpAddress::Ipv4(ip.dst_addr()),
            ip.payload(),
        )
    };
    assert_eq!((src, dst), (destination, flow.source));
    let pkt = UdpPacket::new_checked(bytes).unwrap();
    assert_eq!((pkt.src_port(), pkt.dst_port()), (53, 40123));
    assert!(pkt.verify_checksum(&src, &dst));
    let resp = pkt.payload();
    assert_eq!(
        (&resp[..2], resp[3] & 15, &resp[resp.len() - 4..]),
        (&0x6789u16.to_be_bytes()[..], 0, &[192, 0, 2, 55][..])
    );
    flow.client.received_packets.clear();
}

// Test: Send fragmented DNS-over-TCP queries over IPv4/IPv6 across refresh.
// Expected: Static answers match IDs/IPs and clean FIN closes the flow.
#[pal_async::async_test]
async fn dns_tcp_answers_fragmented_queries_over_both_ip_families(driver: DefaultDriver) {
    for v6 in [false, true] {
        let mut flow = GuestTcp::new(driver.clone(), v6);
        flow.establish();
        for id in [0x1234, 0x5678] {
            let resp = send_and_collect_dns_reply(&mut flow, id);
            assert_eq!(
                usize::from(u16::from_be_bytes(resp[..2].try_into().unwrap())),
                resp.len() - 2
            );
            assert_eq!((&resp[2..4], resp[5] & 15), (&id.to_be_bytes()[..], 0));
            assert_eq!(u16::from_be_bytes(resp[8..10].try_into().unwrap()), 1);
            assert_eq!(&resp[resp.len() - 4..], &[192, 0, 2, 55]);
            flow.acknowledgement = Some(flow.acknowledgement.unwrap() + resp.len());
            flow.send(TcpControl::None, &[]);
            flow.poll();
            flow.stack.access(&mut flow.client).refresh_driver();
        }
        flow.send(TcpControl::Fin, &[]);
        assert!(flow.poll().iter().any(|r| r.control == TcpControl::Fin));
    }
}

// Test: Query an unknown static DNS name over TCP without a resolver backend.
// Expected: Returns a framed SERVFAIL carrying the original transaction ID.
#[pal_async::async_test]
async fn dns_tcp_static_miss_returns_servfail_without_external_resolution(driver: DefaultDriver) {
    let mut flow = GuestTcp::new(driver, false);
    flow.establish();
    flow.send(TcpControl::None, &framed_query(0x4567, "missing.test"));
    let resp: Vec<_> = flow.poll().into_iter().flat_map(|r| r.payload).collect();
    assert_eq!(&resp[2..4], &0x4567u16.to_be_bytes());
    assert_eq!(resp[5] & 15, 2);
}

// Test: Send a zero-length DNS-over-TCP frame on an established connection.
// Expected: Invalid framing triggers a TCP RST on the guest connection.
#[pal_async::async_test]
async fn invalid_dns_tcp_framing_resets_the_guest_connection(driver: DefaultDriver) {
    let mut flow = GuestTcp::new(driver, false);
    flow.establish();
    flow.send(TcpControl::None, &[0, 0]);
    assert!(flow.poll().iter().any(|r| r.control == TcpControl::Rst));
}

// Test: Send unknown ACK and RST before opening an unscaled DNS TCP flow.
// Expected: Unknown ACK gets RST, RST is ignored, and SYN handshake succeeds.
#[pal_async::async_test]
async fn unknown_tcp_segments_do_not_reserve_the_guest_tuple(driver: DefaultDriver) {
    let mut flow = GuestTcp::new(driver, false);
    flow.acknowledgement = Some(TcpSeqNumber(987));
    flow.send(TcpControl::None, &[]);
    let replies = flow.replies();
    assert_eq!(replies.len(), 1);
    assert_eq!(
        (replies[0].control, replies[0].sequence),
        (TcpControl::Rst, TcpSeqNumber(987))
    );
    flow.send(TcpControl::Rst, &[]);
    assert!(flow.replies().is_empty());
    flow.acknowledgement = None;
    flow.send(TcpControl::Syn, &[]);
    let replies = flow.replies();
    assert_eq!(replies[0].control, TcpControl::Syn);
    flow.acknowledgement = Some(replies[0].sequence + 1);
    flow.send(TcpControl::None, &[]);
}

// Test: Inject bad ACKs, old data, and in-window SYN/RST on established flows.
// Expected: Invalid segments are rejected/challenged and later DNS works.
#[pal_async::async_test]
async fn established_tcp_validation_preserves_a_usable_dns_connection(driver: DefaultDriver) {
    for case in 0..5 {
        let mut flow = GuestTcp::new(driver.clone(), false);
        flow.establish();
        inject_tcp_validation_case(&mut flow, case);
        flow.send(TcpControl::None, &framed_query(123, "guest.test"));
        let resp: Vec<_> = flow.poll().into_iter().flat_map(|r| r.payload).collect();
        assert_eq!(&resp[2..4], &123u16.to_be_bytes());
        assert_eq!(&resp[resp.len() - 4..], &[192, 0, 2, 55]);
    }
}

// Test: Fail handshake with a bad ACK, reconnect, then send an exact RST.
// Expected: Bad handshake resets, retry connects, and post-RST ACK gets RST.
#[pal_async::async_test]
async fn failed_handshakes_and_exact_resets_release_the_guest_tuple(driver: DefaultDriver) {
    let mut flow = GuestTcp::new(driver, false);
    flow.send(TcpControl::Syn, &[]);
    let syn = flow.replies();
    flow.acknowledgement = Some(syn[0].sequence + 2);
    flow.send(TcpControl::None, &[]);
    assert_eq!(flow.replies()[0].control, TcpControl::Rst);
    flow.acknowledgement = None;
    flow.establish();
    flow.send(TcpControl::Rst, &[]);
    assert!(flow.replies().is_empty());
    flow.send(TcpControl::None, &[]);
    assert_eq!(flow.replies()[0].control, TcpControl::Rst);
}

// Test: Send static UDP DNS queries to gateway and alternate IPv4/IPv6 IPs.
// Expected: Replies use the queried source IP, matching ID, and static IP.
#[pal_async::async_test]
async fn udp_static_dns_intercepts_gateway_and_alternate_resolver_queries(driver: DefaultDriver) {
    for v6 in [false, true] {
        let mut flow = GuestTcp::new(driver.clone(), v6);
        let alt = if v6 {
            IpAddress::Ipv6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddress::Ipv4(Ipv4Addr::LOCALHOST)
        };
        let gw = flow.destination;
        assert_udp_static_dns(&mut flow, v6, gw);
        assert_udp_static_dns(&mut flow, v6, alt);
    }
}
