// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::bnic::{ManaQueryDeviceCfgResp, ManaRxcompOobFlags, ManaTxLongOob, ManaTxShortOob};
use crate::{
    CqEqDoorbellValue, CqeParams, EqeParams, GdmaCreateDmaRegionReq, GdmaCreateQueueReq, GdmaDevId,
    GdmaDevType, GdmaMsgHdr, GdmaQueueType, GdmaReqHdr, WqDoorbellValue, WqeParams,
};
use test_with_tracing::test;
use zerocopy::{FromBytes, FromZeros, IntoBytes};

// Test: Interpret and build producer doorbells and completion owner fields.
// Expected: Queue IDs retain 24 bits, work tails retain 32 bits, completion
//       owners occupy the top three bits, and control flags do not alias.
#[test]
fn doorbells_and_completion_owners_keep_independent_wire_fields() {
    let cq = CqEqDoorbellValue::from(0xfedc_ba98_ab65_4321);
    assert_eq!(cq.id(), 0x654321);
    assert_eq!(cq.reserved(), 0xab);
    assert_eq!(cq.tail(), 0x7edcba98);
    assert!(cq.arm());
    let cq = CqEqDoorbellValue::new()
        .with_id(0x654321)
        .with_reserved(0xab)
        .with_tail(0x7edcba98)
        .with_arm(true);
    assert_eq!(u64::from(cq), 0xfedc_ba98_ab65_4321);

    let wq = WqDoorbellValue::new()
        .with_id(0x654321)
        .with_num_rwqe(0x12)
        .with_tail(0x89abcdef);
    assert_eq!(u64::from(wq), 0x89ab_cdef_1265_4321);
    let cqe = CqeParams::from(0xad65_4321);
    assert_eq!(cqe.wq_number(), 0x654321);
    assert!(cqe.is_send_wq());
    assert!(!cqe.cmpln());
    assert_eq!(cqe.reserved(), 3);
    assert_eq!(cqe.owner_count(), 5);
    for (raw, send, completion, owner) in [
        (0x0100_0000, true, false, 0),
        (0x0200_0000, false, true, 0),
        (0x2000_0000, false, false, 1),
        (0x4000_0000, false, false, 2),
        (0x8000_0000, false, false, 4),
    ] {
        let cqe = CqeParams::from(raw);
        assert_eq!(cqe.is_send_wq(), send);
        assert_eq!(cqe.cmpln(), completion);
        assert_eq!(cqe.owner_count(), owner);
    }
    let eqe = EqeParams::from(0xf234_ab87);
    assert_eq!(eqe.event_type(), 0x87);
    assert_eq!(eqe.reserved(), 0xab);
    assert_eq!(eqe.reserved2(), 0x1234);
    assert_eq!(eqe.owner_count(), 7);
    let params = WqeParams::read_from_bytes(&[2, 0xd7, 0x34, 0x92]).unwrap();
    assert_eq!(params.num_sgl_entries(), 2);
    assert_eq!(params.inline_client_oob_size(), 7);
    assert!(!params.client_oob_in_sgl());
    assert_eq!(params.reserved(), 0xd);
    assert_eq!(params.gd_client_unit_data(), 0x1234);
    assert!(!params.reserved2());
    assert!(params.sgl_direct());
}

// Test: Encode a GDMA request with distinct request/response headers and IDs.
// Expected: The 40-byte little-endian prefix preserves header order, 16-bit
//       versions/device IDs, unknown device types and the full activity ID.
#[test]
fn request_header_preserves_wire_widths_and_future_device_types() {
    let wire = [
        0, 0, 0, 0, 12, 0, 0, 0, 1, 0, 0x34, 0x12, 96, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 2, 0,
        0x78, 0x56, 32, 0, 0, 0, 0xdc, 0xfe, 0x65, 0x87, 0x98, 0xba, 0xdc, 0xfe,
    ];
    let header = GdmaReqHdr {
        req: GdmaMsgHdr {
            hdr_type: 0,
            msg_type: 12,
            msg_version: 1,
            hwc_msg_id: 0x1234,
            msg_size: 96,
        },
        resp: GdmaMsgHdr {
            hdr_type: 0,
            msg_type: 12,
            msg_version: 2,
            hwc_msg_id: 0x5678,
            msg_size: 32,
        },
        dev_id: GdmaDevId {
            ty: GdmaDevType(0xfedc),
            instance: 0x8765,
        },
        activity_id: 0xfedcba98,
    };
    assert_eq!(header.as_bytes(), wire);
    let decoded = GdmaReqHdr::read_from_bytes(&wire).unwrap();
    assert_eq!(decoded.req.msg_size, 96);
    assert_eq!(decoded.resp.msg_version, 2);
    assert_eq!(decoded.dev_id.ty.0, 0xfedc);
    assert_eq!(decoded.dev_id.instance, 0x8765);
    assert_eq!(decoded.activity_id, 0xfedcba98);
    assert!(GdmaReqHdr::read_from_bytes(&wire[..39]).is_err());
}

// Test: Marshal a DMA-region prefix and a queue creation request.
// Expected: 64-bit lengths/handles are not truncated, the page-list prefix is
//       24 bytes, and trailing queue policy bytes do not alias word fields.
#[test]
fn dma_and_queue_requests_keep_full_width_handles_and_policy_bytes() {
    let region_wire = [
        0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xff, 0x0f, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0,
        1, 0, 0, 0,
    ];
    let region = GdmaCreateDmaRegionReq {
        length: 0x1122334455667788,
        offset_in_page: 4095,
        gdma_page_type: 0,
        page_count: 2,
        page_addr_list_len: 1,
    };
    assert_eq!(region.as_bytes(), region_wire);
    let decoded = GdmaCreateDmaRegionReq::read_from_bytes(&region_wire).unwrap();
    assert_eq!(decoded.length, 0x1122334455667788);
    assert_eq!(decoded.page_count, 2);
    assert_eq!(decoded.page_addr_list_len, 1);

    let queue_wire = [
        0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0xf0, 0xde, 0xbc, 0x9a, 0x10,
        0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0, 0, 0, 0, 0, 0, 1, 0, 3, 0, 0, 0, 7, 0, 0, 0,
        9, 0, 0, 0, 11, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0,
    ];
    let mut queue = GdmaCreateQueueReq::new_zeroed();
    queue.queue_type = GdmaQueueType(0xffffffff);
    queue.pdid = 0x12345678;
    queue.doorbell_id = 0x9abcdef0;
    queue.gdma_region = 0xfedcba9876543210;
    queue.queue_size = 65536;
    queue.log2_throttle_limit = 3;
    queue.eq_pci_msix_index = 7;
    queue.cq_mod_ctx_id = 9;
    queue.cq_parent_eq_id = 11;
    queue.rq_drop_on_overrun = 1;
    queue.rq_chain_rec_wqes = 1;
    assert_eq!(queue.as_bytes(), queue_wire);
    let decoded = GdmaCreateQueueReq::read_from_bytes(&queue_wire).unwrap();
    assert_eq!(decoded.queue_type.0, 0xffffffff);
    assert_eq!(decoded.gdma_region, 0xfedcba9876543210);
    assert_eq!(decoded.rq_drop_on_overrun, 1);
    assert_eq!(decoded.rq_err_on_wqe_overflow, 0);
    assert_eq!(decoded.rq_chain_rec_wqes, 1);
    assert_eq!(decoded.sq_hw_db, 0);
    assert!(GdmaCreateQueueReq::read_from_bytes(&queue_wire[..55]).is_err());
}

// Test: Marshal BNIC transmit offloads and decode receive checksum metadata.
// Expected: VLAN/queue/transport fields retain their independent wire widths,
//       and checksum success/failure flags occupy distinct positions.
#[test]
fn bnic_offloads_and_receive_checksums_keep_independent_wire_fields() {
    let short = ManaTxShortOob::new()
        .with_pkt_fmt(1)
        .with_is_outer_ipv4(true)
        .with_comp_iphdr_csum(true)
        .with_comp_tcp_csum(true)
        .with_vcq_num(0xabcdef)
        .with_trans_off(0x2ab)
        .with_vsq_frame(0x2345)
        .with_short_vp_offset(0x67);
    assert_eq!(
        short.as_bytes(),
        &[0x35, 0xef, 0xcd, 0xab, 0xab, 0x16, 0x8d, 0x67]
    );
    let long = ManaTxLongOob::new()
        .with_is_encap(true)
        .with_inner_is_ipv6(true)
        .with_inject_vlan_pri_tag(true)
        .with_pcp(5)
        .with_dei(true)
        .with_vlan_id(0xabc)
        .with_inner_frame_offset(0x2aa)
        .with_inner_ip_rel_offset(0x15)
        .with_long_vp_offset(0xdef);
    assert_eq!(
        long.as_bytes(),
        &[0x0b, 0, 0xcd, 0xab, 0xaa, 0x56, 0xef, 0x0d]
    );
    let rx = ManaRxcompOobFlags::read_from_bytes(&[0xbc, 0x3a, 0x55, 0x33]).unwrap();
    assert_eq!(rx.rx_vlan_id(), 0xabc);
    assert!(rx.rx_vlantag_present());
    assert_eq!(rx.rx_hashtype(), 0x155);
    for (raw, expected) in [
        (
            0x0000_2000,
            [true, false, false, false, false, false, false, false],
        ),
        (
            0x0000_4000,
            [false, true, false, false, false, false, false, false],
        ),
        (
            0x0200_0000,
            [false, false, true, false, false, false, false, false],
        ),
        (
            0x0400_0000,
            [false, false, false, true, false, false, false, false],
        ),
        (
            0x0800_0000,
            [false, false, false, false, true, false, false, false],
        ),
        (
            0x1000_0000,
            [false, false, false, false, false, true, false, false],
        ),
        (
            0x2000_0000,
            [false, false, false, false, false, false, true, false],
        ),
        (
            0x4000_0000,
            [false, false, false, false, false, false, false, true],
        ),
    ] {
        let flags = ManaRxcompOobFlags::from(raw);
        assert_eq!(
            [
                flags.rx_outer_iphdr_csum_succeed(),
                flags.rx_outer_iphdr_csum_fail(),
                flags.rx_iphdr_csum_succeed(),
                flags.rx_iphdr_csum_fail(),
                flags.rx_tcp_csum_succeed(),
                flags.rx_tcp_csum_fail(),
                flags.rx_udp_csum_succeed(),
                flags.rx_udp_csum_fail(),
            ],
            expected
        );
    }
}

// Test: Negotiate each capability separately and report extreme link speeds.
// Expected: Capability bits cannot be exchanged or enabled by reserved bits;
//       conversion preserves a one-Mbps speed and the full 32-bit Mbps maximum.
#[test]
fn independent_capabilities_and_extreme_link_speeds_preserve_negotiation() {
    for (bits, expected) in [
        (0, [false, false, false]),
        (1, [true, false, false]),
        (2, [false, true, false]),
        (4, [false, false, true]),
        (0xf8, [false, false, false]),
    ] {
        for (speed, expected_speed) in [(1u32, 1_000_000u64), (u32::MAX, 4_294_967_295_000_000)] {
            let mut wire = [0; 48];
            wire[0] = bits;
            wire[44..48].copy_from_slice(&speed.to_le_bytes());
            let response = ManaQueryDeviceCfgResp::read_from_bytes(&wire).unwrap();
            assert_eq!(
                [
                    response.cap_query_link_status(),
                    response.cap_ethertype_enforcement(),
                    response.cap_filter_state_query(),
                ],
                expected
            );
            assert_eq!(response.link_speed_bps(), expected_speed);
        }
    }
}
