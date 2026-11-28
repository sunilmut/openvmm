// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests of the DNS resolver's pending-request limit.

use super::*;
use test_with_tracing::test;

struct HoldingBackend;

impl DnsBackend for HoldingBackend {
    fn query(
        &self,
        _request: &DnsRequest<'_>,
        _response_sender: Sender<DnsResponse>,
        _query_id: u64,
    ) {
    }
}

fn request() -> DnsRequest<'static> {
    static QUERY: [u8; 28] = [
        0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, b'l', b'i', b'm', b'i', b't', 4, b't', b'e',
        b's', b't', 0, 0, 1, 0, 1,
    ];
    DnsRequest {
        flow: DnsFlow {
            src: "10.0.0.2:10000".parse().unwrap(),
            dst: "10.0.0.1:53".parse().unwrap(),
            gateway_mac: EthernetAddress([0x52, 0x54, 0, 0, 0, 1]),
            client_mac: EthernetAddress([0x52, 0x54, 0, 0, 0, 2]),
            transport: DnsTransport::Udp,
        },
        dns_query: &QUERY,
    }
}

// Test: Keep 256 DNS queries pending and submit another complete UDP query.
// Expected: The next query receives a correlated SERVFAIL without evicting work.
#[test]
fn default_pending_request_limit_returns_servfail() {
    let mut resolver = DnsResolver::new_for_test(Arc::new(HoldingBackend));
    let request = request();
    for _ in 0..DEFAULT_MAX_PENDING_DNS_REQUESTS {
        assert!(resolver.submit_udp_query(&request).unwrap().is_none());
    }

    let response = resolver
        .submit_udp_query(&request)
        .unwrap()
        .expect("the pending-request limit must return SERVFAIL");
    let mut expected = request.dns_query.to_vec();
    expected[2..4].copy_from_slice(&[0x81, 0x82]);
    assert_eq!(response.response_data, expected);
    assert_eq!(response.flow.src, request.flow.src);
    assert_eq!(response.flow.dst, request.flow.dst);
    assert_eq!(response.flow.client_mac, request.flow.client_mac);
    assert_eq!(response.flow.gateway_mac, request.flow.gateway_mac);
    assert_eq!(
        resolver
            .submit_udp_query(&request)
            .unwrap()
            .unwrap()
            .response_data,
        expected,
        "rejecting a request must not release another pending request's slot"
    );
}
