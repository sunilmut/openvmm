// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for VMBus client offer filtering and precedence rules.

use super::*;
use crate::filter::ClientFilterBuilder;
use crate::filter::FilterDefinition;
use test_with_tracing::test;

fn offer_ids(offers: &[OfferInfo]) -> Vec<u32> {
    offers.iter().map(|o| o.offer.channel_id.0).collect()
}

fn send_offer(server: &TestServer, id: u32, interface_id: Guid, instance_id: Guid) {
    server.send(in_msg(
        MessageType::OFFER_CHANNEL,
        protocol::OfferChannel {
            channel_id: ChannelId(id),
            interface_id,
            instance_id,
            ..FromZeros::new_zeroed()
        },
    ));
}

async fn next_id(result: &mut ConnectResult) -> u32 {
    result.offer_recv.next().await.unwrap().offer.channel_id.0
}

async fn shutdown_and_assert_closed(filter: filter::ClientFilter, mut results: Vec<ConnectResult>) {
    filter.shutdown().await;
    for res in &mut results {
        assert!(res.offer_recv.next().await.is_none());
    }
}

// Test: Route initial and hot-added offers via instance/interface/rest filters.
// Expected: Instance beats interface; catch-all receives remaining offers.
#[async_test]
async fn filters_route_initial_and_dynamic_offers_with_instance_precedence(driver: DefaultDriver) {
    let (mut server, mut client) = test_init(&driver);
    let mut connection = server.get_channels(&mut client, 4).await;
    let interface = connection.offers[0].offer.interface_id;
    let instance = connection.offers[0].offer.instance_id;
    connection.offers[2].offer.interface_id = interface;
    let version = connection.version;
    let mut by_iface = FilterDefinition::new("interface").by_interface(interface);
    let mut by_inst = FilterDefinition::new("instance").by_instance(interface, instance);
    let mut rest = FilterDefinition::new("rest").rest();
    let mut builder = ClientFilterBuilder::new();
    builder.add(&mut by_iface).add(&mut by_inst).add(&mut rest);
    let filter = builder.build(driver, connection);
    let (mut by_iface, mut by_inst, mut rest) = (by_iface.take(), by_inst.take(), rest.take());
    assert_eq!(by_inst.version, version);
    assert_eq!(offer_ids(&by_inst.offers), [0]);
    assert_eq!(offer_ids(&by_iface.offers), [2]);
    assert_eq!(offer_ids(&rest.offers), [1, 3]);
    send_offer(&server, 4, interface, instance);
    send_offer(&server, 5, interface, Guid::new_random());
    send_offer(&server, 6, Guid::new_random(), Guid::new_random());
    assert_eq!(next_id(&mut by_inst).await, 4);
    assert_eq!(next_id(&mut by_iface).await, 5);
    assert_eq!(next_id(&mut rest).await, 6);
    shutdown_and_assert_closed(filter, vec![by_inst, by_iface, rest]).await;
}

// Test: Register overlapping interface filters without a catch-all consumer.
// Expected: First match receives offers; unmatched offers do not leak.
#[async_test]
async fn filters_choose_first_match_and_reject_unmatched_offers(driver: DefaultDriver) {
    let (mut server, mut client) = test_init(&driver);
    let connection = server.get_channels(&mut client, 2).await;
    let interface = connection.offers[0].offer.interface_id;
    let mut first = FilterDefinition::new("first").by_interface(interface);
    let mut second = FilterDefinition::new("second").by_interface(interface);
    let mut builder = ClientFilterBuilder::new();
    builder.add(&mut first).add(&mut second);
    let filter = builder.build(driver, connection);
    let mut first = first.take();
    let mut second = second.take();
    assert_eq!(offer_ids(&first.offers), [0]);
    assert!(second.offers.is_empty());
    send_offer(&server, 2, Guid::new_random(), Guid::new_random());
    send_offer(&server, 3, interface, Guid::new_random());
    assert_eq!(first.offer_recv.next().await.unwrap().offer.channel_id.0, 3);
    filter.shutdown().await;
    assert!(first.offer_recv.next().await.is_none());
    assert!(second.offer_recv.next().await.is_none());
}
