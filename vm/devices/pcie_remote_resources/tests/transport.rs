// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Wire-transport conformance for PCIe simulator configuration.

use mesh::OwnedMessage;
use pcie_remote_resources::DEFAULT_SOCKET_ADDR;
use pcie_remote_resources::PcieRemoteHandle;
use test_with_tracing::test;

const INSTANCE_ID: guid::Guid = guid::guid!("9f735b2a-6c8d-4e10-b2a5-3901c6e8df74");
const IPV6_ENDPOINT: &str = "[2001:db8::7]:49152";
const HOST_UNIT_ID: u16 = u16::MAX;
const CONTROLLER_ID: u16 = 0x1234;

// Test: Transport PCIe simulator configuration with absent and explicit IPv6
//   endpoints and distinct full-width host-unit and controller identities.
// Expected: Endpoint selection and every independent routing identity survive
//   actual wire serialization without collapsing absence into an override.
#[test]
fn simulator_endpoint_and_route_survive_transport() {
    for (socket_addr, endpoint) in [
        (None, DEFAULT_SOCKET_ADDR),
        (Some(IPV6_ENDPOINT), IPV6_ENDPOINT),
    ] {
        let handle = PcieRemoteHandle {
            instance_id: INSTANCE_ID,
            socket_addr: socket_addr.map(str::to_owned),
            hu: HOST_UNIT_ID,
            controller: CONTROLLER_ID,
        };
        let wire = OwnedMessage::new(handle).serialize();
        let decoded: PcieRemoteHandle = OwnedMessage::serialized(wire).parse().unwrap();
        assert_eq!(decoded.instance_id, INSTANCE_ID);
        assert_eq!(decoded.hu, HOST_UNIT_ID);
        assert_eq!(decoded.controller, CONTROLLER_ID);
        assert_eq!(decoded.socket_addr.as_deref(), socket_addr);
        assert_eq!(decoded.socket_addr(), endpoint);
    }
}
