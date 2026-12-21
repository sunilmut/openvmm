// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Transmit descriptor-chain, malformed-TX, and offload parsing tests.

use super::*;
use test_with_tracing::test;

async fn sync_worker(harness: &mut TestHarness) {
    let (tx, mut rx) = mesh::channel();
    harness
        .device
        .coordinator
        .update_with(move |_, coordinator| {
            coordinator.unwrap().workers[0].update_with(move |_, _| tx.send(()));
        });
    mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(rx.next())
        .await
        .expect("timed out synchronizing with worker")
        .expect("worker synchronization channel closed");
}

fn post_guarded_tx_chain(harness: &mut TestHarness, pieces: &[&[u8]]) -> Vec<(u64, Vec<u8>)> {
    let mut regions = Vec::new();
    for (index, piece) in pieces.iter().enumerate() {
        let base = harness.alloc_data((piece.len() + 32) as u32);
        let mut expected = vec![0xcc; piece.len() + 32];
        expected[16..16 + piece.len()].copy_from_slice(piece);
        harness.mem.write_at(base, &expected).unwrap();
        write_descriptor(
            &harness.mem,
            TX_DESC_ADDR,
            index as u16,
            base + 16,
            piece.len() as u32,
            DescriptorFlags::new()
                .with_write(index == 2)
                .with_next(index + 1 < pieces.len()),
            if index + 1 < pieces.len() {
                index as u16 + 1
            } else {
                0
            },
        );
        regions.push((base, expected));
    }
    make_available(
        &harness.mem,
        TX_AVAIL_ADDR,
        QUEUE_SIZE,
        0,
        &mut harness.tx_avail_idx,
    );
    harness.tx_event.signal();
    regions
}

fn assert_scattered_tx_segments(
    log: &[Vec<TxSegmentInfo>],
    regions: &[(u64, Vec<u8>)],
    packet: &[u8],
) {
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].len(), 2);
    let head = &log[0][0];
    let tail = &log[0][1];
    assert!(head.is_head);
    assert_eq!(head.tx_id, Some(0));
    assert_eq!(head.gpa, regions[1].0 + 16 + 7);
    assert_eq!(head.len, 2);
    assert_eq!(head.data, packet[..2]);
    assert!(!tail.is_head);
    assert_eq!(tail.tx_id, None);
    assert_eq!(tail.gpa, regions[3].0 + 16);
    assert_eq!(tail.len, 62);
    assert_eq!(tail.data, packet[2..]);
    let metadata = head.metadata.as_ref().unwrap();
    assert_eq!(metadata.segment_count, 2);
    assert_eq!(metadata.len, 64);
    assert_eq!(metadata.l2_len, 14);
    assert_eq!(metadata.l3_len, 20);
    assert_eq!(metadata.l4_len, 0);
    assert_eq!(metadata.max_segment_size, 0);
    let expected_flags = TxFlags::new()
        .with_is_ipv4(true)
        .with_offload_tcp_checksum(true);
    assert_eq!(metadata.flags.into_bits(), expected_flags.into_bits());
}

fn post_single_tx_desc(harness: &mut TestHarness, index: u16, gpa: u64, len: u32) {
    write_descriptor(
        &harness.mem,
        TX_DESC_ADDR,
        index,
        gpa,
        len,
        DescriptorFlags::new(),
        0,
    );
    make_available(
        &harness.mem,
        TX_AVAIL_ADDR,
        QUEUE_SIZE,
        index,
        &mut harness.tx_avail_idx,
    );
    harness.tx_event.signal();
}

fn assert_regions_intact(mem: &GuestMemory, regions: &[(u64, Vec<u8>)], peer: u64) {
    for (base, expected) in regions {
        let mut bytes = vec![0; expected.len()];
        mem.read_at(*base, &mut bytes).unwrap();
        assert_eq!(&bytes, expected);
    }
    let mut peer_bytes = [0; 128];
    mem.read_at(peer, &mut peer_bytes).unwrap();
    assert_eq!(peer_bytes, [0xcc; 128]);
}

fn check_tcp_gso_case(eth: &[u8], hdr_len: u16, pkt_len: u32, mss: u16, segmented: bool) {
    let hdr = make_virtio_header(
        true,
        VirtioNetHeaderGsoProtocol::TCPV4,
        hdr_len,
        mss,
        34,
        16,
    );
    let meta = Worker::parse_tx_offloads(Some(&hdr), eth, pkt_len, features_tso(), no_bank1());
    let expected = TxFlags::new()
        .with_is_ipv4(true)
        .with_offload_tcp_checksum(true)
        .with_offload_tcp_segmentation(segmented)
        .with_offload_ip_header_checksum(segmented);
    assert_eq!(meta.flags.into_bits(), expected.into_bits());
    assert_eq!(meta.max_segment_size, if segmented { mss } else { 0 });
    assert_eq!((meta.l2_len, meta.l3_len), (14, 20));
    if segmented {
        assert_eq!(meta.l4_len as u16, hdr_len - 34);
    }
}

fn make_ipv4_test_packet() -> Vec<u8> {
    let mut packet: Vec<u8> = (0..64).map(|i| (i * 37) as u8).collect();
    packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    packet
}

fn make_vlan_ipv4_header() -> [u8; 18] {
    let mut vlan = [0; 18];
    vlan[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
    vlan[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    vlan
}

// Test: Transmit a split wire header and binary frame around a writable
//       descriptor while an RX buffer remains outstanding.
// Expected: Exact readable bytes, addresses and offload metadata reach the
//       backend; async ownership, RX peer bytes and every guard are preserved.
#[async_test]
async fn scattered_tx_preserves_bytes_metadata_and_peer(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let features = VirtioDeviceFeatures::new().with_bank(0, features_csum().into_bits());
    let mut backend = harness.enable_and_get_handle_with_features(features).await;
    backend.tx_avail_behavior.lock().sync = false;
    let peer = harness.post_rx_buffer_and_signal(8, 128);
    backend.wait_for_rx_pending().await;
    harness.mem.write_at(peer, &[0xcc; 128]).unwrap();
    // Virtio wire bytes: NEEDS_CSUM, csum_start=34, TCP offset=16.
    let header = [1, 0, 0, 0, 0, 0, 34, 0, 16, 0, 0, 0];
    let packet = make_ipv4_test_packet();
    let second = [&header[5..], &packet[..2]].concat();
    let pieces: [&[u8]; 4] = [&header[..5], &second, &[0xd7; 16], &packet[2..]];
    let regions = post_guarded_tx_chain(&mut harness, &pieces);
    backend.wait_for_tx_avail().await;
    sync_worker(&mut harness).await;
    assert_eq!(harness.try_read_tx_used(), None);
    assert_eq!(harness.try_read_rx_used(), None);
    assert_scattered_tx_segments(&backend.take_tx_avail_log(), &regions, &packet);
    backend.complete_tx(vec![TxId(0)]);
    assert_eq!(harness.wait_for_used().await, (0, 0));
    assert_regions_intact(&harness.mem, &regions, peer);
    backend.inject_rx_packet(&packet);
    assert_eq!(harness.wait_for_rx_used().await, (8, 76));
    assert_rx_payload(&harness.mem, peer, &packet);
    harness.disable().await;
}

// Test: Submit undersized and unmapped TX headers, then a valid packet.
// Expected: Bad work completes with zero bytes and never reaches the backend;
//       unrelated guest bytes stay intact and the next valid packet succeeds.
#[async_test]
async fn malformed_tx_is_dropped_without_poisoning_next_packet(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let backend = harness.enable_and_get_handle().await;
    let guard = harness.alloc_data(64);
    harness.mem.write_at(guard, &[0xcc; 64]).unwrap();
    for (index, address, len) in [(0, guard + 16, 11), (2, TOTAL_MEM_SIZE as u64, 76)] {
        post_single_tx_desc(&mut harness, index, address, len);
        assert_eq!(harness.wait_for_used().await, (index, 0));
        assert!(backend.take_tx_avail_log().is_empty());
        let mut bytes = [0; 64];
        harness.mem.read_at(guard, &mut bytes).unwrap();
        assert_eq!(bytes, [0xcc; 64]);
    }
    harness.post_tx_and_signal(4, 64);
    assert_eq!(harness.wait_for_used().await, (4, 0));
    let log = backend.take_tx_avail_log();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].len(), 1);
    assert_eq!(log[0][0].tx_id, Some(4));
    assert_eq!(log[0][0].data, [0xab; 64]);
    harness.disable().await;
}

// Test: Decode checksum requests at packet bounds, truncated Ethernet/VLAN
//       prefixes, and absent feature negotiation.
// Expected: Invalid requests disable offloads while an exact fit keeps TCP.
#[test]
fn checksum_bounds_and_missing_features_disable_offloads() {
    let ipv4 = make_eth_header(ETHERTYPE_IPV4);
    let vlan = make_vlan_ipv4_header();
    let valid = make_virtio_header(true, VirtioNetHeaderGsoProtocol::NONE, 0, 0, 34, 16);
    let invalid = [
        (34, 16, 51, &ipv4[..], features_csum()),
        (14, 16, 64, &ipv4[..], features_csum()),
        (u16::MAX, 16, 64, &ipv4[..], features_csum()),
        (34, u16::MAX, 64, &ipv4[..], features_csum()),
        (34, 16, 64, &ipv4[..13], features_csum()),
        (38, 16, 64, &vlan[..17], features_csum()),
        (34, 16, 64, &ipv4[..], NetworkFeaturesBank0::new()),
    ];
    for (csum_start, csum_offset, len, prefix, features) in invalid {
        let hdr = VirtioNetHeader {
            csum_start,
            csum_offset,
            ..valid
        };
        let meta = Worker::parse_tx_offloads(Some(&hdr), prefix, len, features, no_bank1());
        assert_eq!((meta.flags.into_bits(), meta.max_segment_size), (0, 0));
    }
    let meta = Worker::parse_tx_offloads(Some(&valid), &ipv4, 52, features_csum(), no_bank1());
    let expected = TxFlags::new()
        .with_is_ipv4(true)
        .with_offload_tcp_checksum(true);
    assert_eq!(meta.flags.into_bits(), expected.into_bits());
    assert_eq!((meta.l2_len, meta.l3_len), (14, 20));
}

// Test: Decode unknown and legacy UDP GSO protocols alongside a valid checksum.
// Expected: Segmentation stays off while the TCP checksum request survives.
#[test]
fn unknown_gso_protocols_preserve_valid_checksum() {
    let ipv4 = make_eth_header(ETHERTYPE_IPV4);
    let expected = TxFlags::new()
        .with_is_ipv4(true)
        .with_offload_tcp_checksum(true);
    for protocol in [
        VirtioNetHeaderGsoProtocol(2),
        VirtioNetHeaderGsoProtocol::UDP,
    ] {
        let header = make_virtio_header(true, protocol, 54, 1460, 34, 16);
        let meta = Worker::parse_tx_offloads(
            Some(&header),
            &ipv4,
            64,
            features_tso(),
            features_uso_bank1(),
        );
        assert_eq!(meta.flags.into_bits(), expected.into_bits());
        assert_eq!(meta.max_segment_size, 0);
    }
}

// Test: Decode TCP GSO headers at the backend's L4-width boundary and outside
//       packet/header bounds, including a zero MSS.
// Expected: Only valid widths and in-packet headers enable segmentation;
//       invalid GSO requests retain the independently valid checksum request.
#[test]
fn segmentation_header_bounds_preserve_valid_checksum() {
    let eth = make_eth_header(ETHERTYPE_IPV4);
    for (hdr_len, pkt_len, mss, segmented) in [
        (54, 54, 1460, true),
        (54, 53, 1460, false),
        (34, 1000, 1460, false),
        (0, 1000, 1460, false),
        (289, 1000, 1460, true),
        (290, 1000, 1460, false),
        (54, 1000, 0, false),
    ] {
        check_tcp_gso_case(&eth, hdr_len, pkt_len, mss, segmented);
    }
}
